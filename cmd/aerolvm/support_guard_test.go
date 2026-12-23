package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The bundle's fixed lists must hold every name sandboxd and the operator
// write: a name off a list comes out as "other", which hides what support
// needs. These readers find those names with go/ast rather than a regex,
// so a call shape they do not know is reported as a problem, never
// skipped, and each guard also checks it found at least a floor of names.

// goDir is the non-test Go files of one folder (one package), parsed.
type goDir struct {
	fset  *token.FileSet
	files []*ast.File
	// named holds the package-level constants and variables that have a
	// value.
	named map[string]ast.Expr
}

func parseGoDir(dir string) (*goDir, error) {
	d := &goDir{fset: token.NewFileSet(), named: map[string]ast.Expr{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(d.fset, filepath.Join(dir, n), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		d.files = append(d.files, f)
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST && g.Tok != token.VAR {
				continue
			}
			for _, s := range g.Specs {
				vs := s.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						d.named[name.Name] = vs.Values[i]
					}
				}
			}
		}
	}
	return d, nil
}

// constString is e's value when the code fixes it: a string literal, a
// name that name resolves, a string(...) conversion, or a sum of these.
func constString(e ast.Expr, name func(ast.Expr) (string, bool)) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			s, err := strconv.Unquote(e.Value)
			return s, err == nil
		}
	case *ast.ParenExpr:
		return constString(e.X, name)
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			a, ok := constString(e.X, name)
			b, ok2 := constString(e.Y, name)
			return a + b, ok && ok2
		}
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "string" && len(e.Args) == 1 {
			return constString(e.Args[0], name)
		}
	case *ast.Ident, *ast.SelectorExpr:
		return name(e)
	}
	return "", false
}

// packageName resolves a package-level name of d. The depth limit stops a
// variable that names itself.
func (d *goDir) packageName(depth int) func(ast.Expr) (string, bool) {
	return func(e ast.Expr) (string, bool) {
		id, ok := e.(*ast.Ident)
		if !ok || depth > 8 {
			return "", false
		}
		v, ok := d.named[id.Name]
		if !ok {
			return "", false
		}
		return constString(v, d.packageName(depth+1))
	}
}

// linkMetricNames reads, in every package under root, the name of each
// expvar the code makes, and returns those that start with
// aerolvm_cluster_link. A name it cannot read is a problem.
func linkMetricNames(root string) (names, problems []string, err error) {
	err = filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil || !e.IsDir() {
			return err
		}
		if e.Name() == "testdata" {
			return filepath.SkipDir // not built, as for go build
		}
		d, err := parseGoDir(path)
		if err != nil {
			return err
		}
		for _, f := range d.files {
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || len(call.Args) == 0 || !strings.HasPrefix(sel.Sel.Name, "New") && sel.Sel.Name != "Publish" {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "expvar" {
					return true
				}
				switch name, ok := constString(call.Args[0], d.packageName(0)); {
				case !ok:
					problems = append(problems, fmt.Sprintf("%s: expvar.%s with a name this test cannot read", d.fset.Position(call.Pos()), sel.Sel.Name))
				case strings.HasPrefix(name, "aerolvm_cluster_link"):
					names = append(names, name)
				}
				return true
			})
		}
		return nil
	})
	return names, problems, err
}

// supportEventEmitters are the event recorder's methods, by the index of
// their reason argument.
var supportEventEmitters = map[string]int{"Event": 2, "Eventf": 2, "AnnotatedEventf": 3}

// operatorEventReasons reads every event reason the operator's controllers
// (in controllerDir) can write: the reason argument of each recorder call,
// and of each wrapper that passes one of its parameters on as the reason
// (r.event, prepareEvent, setState), resolved to the constants it can be.
// A name of the API package (apiDir) resolves there; a local variable
// resolves to every value the function assigns it; a field (e.reason)
// resolves as fieldValues says. calls counts the calls
// whose reason resolved. A reason it cannot resolve is a problem.
func operatorEventReasons(controllerDir, apiDir string) (calls int, reasons, problems []string, err error) {
	ctl, err := parseGoDir(controllerDir)
	if err != nil {
		return 0, nil, nil, err
	}
	api, err := parseGoDir(apiDir)
	if err != nil {
		return 0, nil, nil, err
	}
	wrappers := map[string]int{}
	reasonArg := func(call *ast.CallExpr) (ast.Expr, bool) {
		var name string
		switch f := call.Fun.(type) {
		case *ast.SelectorExpr:
			name = f.Sel.Name
		case *ast.Ident:
			name = f.Name
		}
		i, ok := supportEventEmitters[name]
		if !ok {
			i, ok = wrappers[name]
		}
		if !ok || i >= len(call.Args) {
			return nil, false
		}
		return call.Args[i], true
	}
	params := func(fd *ast.FuncDecl) []string {
		var out []string
		for _, field := range fd.Type.Params.List {
			for _, n := range field.Names {
				out = append(out, n.Name)
			}
		}
		return out
	}
	funcs := func(visit func(*ast.File, *ast.FuncDecl)) {
		for _, f := range ctl.files {
			for _, decl := range f.Decls {
				if fd, ok := decl.(*ast.FuncDecl); ok && fd.Body != nil {
					visit(f, fd)
				}
			}
		}
	}
	// A wrapper passes one of its parameters on as a reason. Find them
	// until no new one turns up, so a wrapper of a wrapper is found too.
	for grown := true; grown; {
		grown = false
		funcs(func(_ *ast.File, fd *ast.FuncDecl) {
			ps := params(fd)
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				arg, ok := reasonArg(call)
				id, isID := arg.(*ast.Ident)
				if !ok || !isID {
					return true
				}
				if i := slices.Index(ps, id.Name); i >= 0 {
					if _, known := wrappers[fd.Name.Name]; !known {
						wrappers[fd.Name.Name], grown = i, true
					}
				}
				return true
			})
		})
	}
	funcs(func(f *ast.File, fd *ast.FuncDecl) {
		// The names this file gives the API package.
		apiNames := map[string]bool{}
		for _, imp := range f.Imports {
			if strings.HasSuffix(strings.Trim(imp.Path.Value, `"`), "/operator/api/v1alpha1") {
				name := "v1alpha1"
				if imp.Name != nil {
					name = imp.Name.Name
				}
				apiNames[name] = true
			}
		}
		named := func(e ast.Expr) (string, bool) {
			if sel, ok := e.(*ast.SelectorExpr); ok {
				if x, ok := sel.X.(*ast.Ident); ok && apiNames[x.Name] {
					return api.packageName(0)(sel.Sel)
				}
				return "", false
			}
			return ctl.packageName(0)(e)
		}
		ps := params(fd)
		wi, isWrapper := wrappers[fd.Name.Name]
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			arg, ok := reasonArg(call)
			if !ok {
				return true
			}
			if id, ok := arg.(*ast.Ident); ok && isWrapper && slices.Index(ps, id.Name) == wi {
				return true // the wrapper's own pass-through; its callers are read
			}
			values := []ast.Expr{arg}
			switch a := arg.(type) {
			case *ast.Ident:
				if ctl.named[a.Name] == nil {
					values = localValues(fd.Body, a.Name)
				}
			case *ast.SelectorExpr:
				if x, ok := a.X.(*ast.Ident); ok && !apiNames[x.Name] {
					values = ctl.fieldValues(fd.Body, x.Name, a.Sel.Name)
				}
			}
			var got []string
			for _, v := range values {
				s, ok := constString(v, named)
				if !ok {
					got = nil
					break
				}
				got = append(got, s)
			}
			if len(got) == 0 {
				problems = append(problems, fmt.Sprintf("%s: an event reason this test cannot read", ctl.fset.Position(arg.Pos())))
				return true
			}
			calls++
			reasons = append(reasons, got...)
			return true
		})
	})
	return calls, reasons, problems, nil
}

// localValues is every value body assigns to the local variable name.
func localValues(body *ast.BlockStmt, name string) []ast.Expr {
	var out []ast.Expr
	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Lhs) == len(s.Rhs) {
				for i, l := range s.Lhs {
					if id, ok := l.(*ast.Ident); ok && id.Name == name {
						out = append(out, s.Rhs[i])
					}
				}
			}
		case *ast.ValueSpec:
			for i, id := range s.Names {
				if id.Name == name && i < len(s.Values) {
					out = append(out, s.Values[i])
				}
			}
		}
		return true
	})
	return out
}

// fieldValues is every value the package's composite literals give field f
// of x's struct type, where x is a variable of body. The data ring's
// events are built as values and raised after the status write, so their
// reasons reach the event call as a field. There is no type checker here:
// x's type is the one struct type that has every field body reads from x.
// No such type, more than one, or a literal that leaves f out is nil (a
// problem), never a guess.
func (d *goDir) fieldValues(body *ast.BlockStmt, x, f string) []ast.Expr {
	read := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := s.X.(*ast.Ident); ok && id.Name == x {
				read[s.Sel.Name] = true
			}
		}
		return true
	})
	typ, index, found := "", 0, 0
	for _, file := range d.files {
		ast.Inspect(file, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				return true
			}
			var names []string
			for _, field := range st.Fields.List {
				for _, name := range field.Names {
					names = append(names, name.Name)
				}
			}
			for name := range read {
				if !slices.Contains(names, name) {
					return true
				}
			}
			typ, index, found = ts.Name.Name, slices.Index(names, f), found+1
			return true
		})
	}
	if found != 1 {
		return nil
	}
	isT := func(e ast.Expr) bool {
		if s, ok := e.(*ast.StarExpr); ok {
			e = s.X
		}
		id, ok := e.(*ast.Ident)
		return ok && id.Name == typ
	}
	var out []ast.Expr
	whole := true
	take := func(cl *ast.CompositeLit) {
		for i, el := range cl.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == f {
					out = append(out, kv.Value)
					return
				}
			} else if i == index {
				out = append(out, el)
				return
			}
		}
		whole = false
	}
	for _, file := range d.files {
		ast.Inspect(file, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			switch t := cl.Type.(type) {
			case *ast.Ident:
				if isT(t) {
					take(cl)
				}
			case *ast.ArrayType:
				// []T{{...}}: the elements leave the type out.
				if isT(t.Elt) {
					for _, el := range cl.Elts {
						if inner, ok := el.(*ast.CompositeLit); ok && inner.Type == nil {
							take(inner)
						}
					}
				}
			}
			return true
		})
	}
	if !whole {
		return nil
	}
	return out
}

// apiStates is the AerolNode states: the API package's State constants.
// setState names an event after the state it sets.
func apiStates(apiDir string) ([]string, error) {
	api, err := parseGoDir(apiDir)
	if err != nil {
		return nil, err
	}
	var out []string
	for name := range api.named {
		if strings.HasPrefix(name, "State") {
			if s, ok := api.packageName(0)(ast.NewIdent(name)); ok {
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// TestSupportGuardsReadTheCode: the operator writes no event reason, and
// sandboxd exports no link counter, that the bundle's lists leave out; and
// each reader finds at least a floor of names, so a reader that misses
// everything fails instead of passing.
func TestSupportGuardsReadTheCode(t *testing.T) {
	calls, reasons, problems, err := operatorEventReasons(filepath.Join(repoRoot, "operator/internal/controller"), filepath.Join(repoRoot, "operator/api/v1alpha1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Errorf("operator: %s; make it a constant, or teach this reader the new shape", p)
	}
	states, err := apiStates(filepath.Join(repoRoot, "operator/api/v1alpha1"))
	if err != nil {
		t.Fatal(err)
	}
	if calls < 25 {
		t.Errorf("read %d operator event calls; want at least 25 (has the operator's code moved?)", calls)
	}
	if len(states) < 10 {
		t.Errorf("read %d AerolNode states; want at least 10 (has the API moved?)", len(states))
	}
	for _, r := range append(reasons, states...) {
		if !supportEventReasons[r] {
			t.Errorf("the operator writes event reason %q; add it to supportEventReasons", r)
		}
	}

	names, problems, err := linkMetricNames(filepath.Join(repoRoot, "internal/cluster"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Errorf("internal/cluster: %s", p)
	}
	if len(names) < len(supportLinkFamilies) {
		t.Errorf("read %d link counters in internal/cluster; the list has %d", len(names), len(supportLinkFamilies))
	}
	for _, n := range names {
		if _, ok := supportLinkFamilies[n]; !ok {
			t.Errorf("sandboxd exports link counter %s; list it in supportLinkFamilies with its label values", n)
		}
	}
	for n := range supportLinkFamilies {
		if !slices.Contains(names, n) {
			t.Errorf("link counter %s is on the list but sandboxd does not export it", n)
		}
	}
	t.Logf("read %d operator event calls (%d reasons), %d AerolNode states, %d link counters", calls, len(reasons), len(states), len(names))
}

// TestSupportGuardReaders: the readers see the call shapes a regex missed
// (review round 3): a first argument with parentheses, AnnotatedEventf, a
// reason that is not only letters, a wrapper of a wrapper, a local
// variable, a link name with a digit or built from a constant; and they
// report what they cannot read instead of skipping it.
func TestSupportGuardReaders(t *testing.T) {
	dir := t.TempDir()
	write := func(path, src string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	apiDir, ctlDir, clusterDir := filepath.Join(dir, "api"), filepath.Join(dir, "ctl"), filepath.Join(dir, "cluster")
	write(filepath.Join(apiDir, "types.go"), `package v1alpha1
const (
	StateUp   = "Up"
	StateDown = "Down"
	Other     = "NotAState"
)
`)
	write(filepath.Join(ctlDir, "c.go"), `package controller
import (
	v1 "example.com/x/operator/api/v1alpha1"
)
const condRefused = "Refused" + "Twice"
func (r *R) event(obj any, typ, reason, msg string) { r.Recorder.Event(obj, typ, reason, msg) }
func (r *R) loud(obj any, why string) { r.event(obj, "Warning", why, "m") }
func (r *R) setState(n any, state string) { r.Recorder.Eventf(n, "Normal", state, "%s", state) }
func (r *R) run(c *C, n any) {
	r.event(c.DeepCopy(), "Normal", "MissedDeepCopy", "m")
	r.Recorder.AnnotatedEventf(c, map[string]string{}, "Normal", "MissedAnnotated", "m")
	r.event(c, "Normal", "Missed-Dash", "m")
	r.loud(c, condRefused)
	state := v1.StateUp
	if c.down {
		state = v1.StateDown
	}
	r.setState(n, state)
	r.setState(n, string(v1.StateDown))
	r.event(c, "Normal", c.reason, "m")
	r.event(c, "Normal", reasonFor(c), "m")
	r.Recorder.Event(c, "Normal")
}
type quiet struct{ reason, level string }
type note struct{ typ, reason, msg string }
type refusal struct{ reason, why string }
func notes() []note {
	out := []note{{"Normal", "Queued", "m"}}
	return append(out, note{typ: "Warning", reason: "QueuedLate", msg: "m"}, note{"Normal", "QueuedThird", "m"})
}
func (r *R) say(c *C) {
	for _, e := range notes() {
		r.event(c, e.typ, e.reason, e.msg)
	}
	f := &refusal{"RefusedAsEvent", "w"}
	r.event(c, "Warning", f.reason, f.why)
	var g *refusal
	r.event(c, "Warning", g.reason, "m")
	q, loud := quiet{level: "x"}, quiet{"Loud", "y"}
	r.event(c, "Normal", q.reason, q.level+loud.level)
}
`)
	write(filepath.Join(clusterDir, "link.go"), `package cluster
import "expvar"
const linkPrefix = "aerolvm_cluster_link_"
var (
	a = expvar.NewInt("aerolvm_cluster_link_v2_dials_total")
	b = expvar.NewMap(linkPrefix + "hops_total")
	c = expvar.NewInt("aerolvm_other_total")
	f = expvar.Func(func() any { return 1 })
)
func dyn(s string) { expvar.NewInt(linkPrefix + s) }
`)
	write(filepath.Join(clusterDir, "sub", "more.go"), `package sub
import "expvar"
var d = expvar.NewFloat("aerolvm_cluster_link_sub_ratio")
`)

	calls, reasons, problems, err := operatorEventReasons(ctlDir, apiDir)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(reasons)
	want := []string{"Down", "Down", "MissedAnnotated", "MissedDeepCopy", "Missed-Dash", "Queued", "QueuedLate", "QueuedThird", "RefusedAsEvent", "RefusedTwice", "Up"}
	slices.Sort(want)
	if !slices.Equal(reasons, want) || calls != 8 {
		t.Errorf("reasons = %v from %d calls; want %v from 8", reasons, calls, want)
	}
	// Line 20: a field of a type the package does not declare. Line 21: a
	// call. Line 38: g reads only reason, which three types have (the last
	// one, refusal, would read). Line 40: one quiet literal leaves reason
	// out (the other one would read).
	wantProblems := []string{"c.go:20:", "c.go:21:", "c.go:38:", "c.go:40:"}
	if len(problems) != len(wantProblems) {
		t.Errorf("problems = %v; want lines 20, 21, 38 and 40", problems)
	} else {
		for i, w := range wantProblems {
			if !strings.Contains(problems[i], w) {
				t.Errorf("problem %d = %q; want %s", i, problems[i], w)
			}
		}
	}
	states, err := apiStates(apiDir)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(states)
	if !slices.Equal(states, []string{"Down", "Up"}) {
		t.Errorf("states = %v", states)
	}

	names, problems, err := linkMetricNames(clusterDir)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"aerolvm_cluster_link_hops_total", "aerolvm_cluster_link_sub_ratio", "aerolvm_cluster_link_v2_dials_total"}) {
		t.Errorf("link names = %v", names)
	}
	if len(problems) != 1 || !strings.Contains(problems[0], "link.go:10:") {
		t.Errorf("problems = %v; want the name built from a parameter (line 10)", problems)
	}

	// A folder that is not there, or Go that does not parse, is an error.
	if _, _, _, err := operatorEventReasons(filepath.Join(dir, "none"), apiDir); err == nil {
		t.Error("a missing controller folder read without an error")
	}
	if _, _, _, err := operatorEventReasons(ctlDir, filepath.Join(dir, "none")); err == nil {
		t.Error("a missing API folder read without an error")
	}
	if _, err := apiStates(filepath.Join(dir, "none")); err == nil {
		t.Error("a missing API folder read without an error")
	}
	write(filepath.Join(dir, "bad", "x.go"), "package x\nfunc {")
	if _, _, err := linkMetricNames(filepath.Join(dir, "bad")); err == nil {
		t.Error("Go that does not parse read without an error")
	}
}
