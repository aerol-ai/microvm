package cluster

import (
	"errors"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The static half of the node self-call rule (#2015) reads each DoPeer
// call's method and path from the code (#2420). It follows the request
// from DoPeer back to the http.NewRequest that built it, then reads the
// method and the URL through '+', fmt.Sprintf, local variables, the string
// a helper returns, and a wrapper's parameters to every call of the
// wrapper, by the types the checker gives. Each part ends as a constant or
// as a hole: a value the guard cannot read. A hole in the base URL (the
// peer's address) is expected; a hole after the path starts stands for
// one segment ("x"); a hole where the path starts, or in the method, stops
// the read, and the call needs a reviewed entry (unresolvedPeerCalls).
//
// What it does not see, on purpose: a hole is one segment, so an id that
// carries a '/' is the caller's to escape (url.PathEscape), as every call
// does today; a request that goes through StampForward is a forward, whose
// path is the caller's own request and whose route the receiver checks
// against the forwarded caller (forwards are #2406).

const (
	// peerShapeCap is how many ways one expression may read before the
	// guard stops on it.
	peerShapeCap = 64
	// peerChainCap is how many wrappers may stand between DoPeer and the
	// call that names the path.
	peerChainCap = 8
	// peerReadCap is how deep helper calls and parameters are followed,
	// against a recursion the busy set does not see.
	peerReadCap = 32
)

// peerPart is one piece of a URL or method: constant text, or a hole.
type peerPart struct {
	text string
	hole bool
	// at is a hole's place, "function: expression", the key of
	// unresolvedPeerCalls when the read stops there.
	at string
}

// peerShape is one way an expression reads.
type peerShape []peerPart

// peerFunc is a function declared in a package the guard reads.
type peerFunc struct {
	pkg  *guardPackage
	decl *ast.FuncDecl
	obj  *types.Func
}

// peerCallSite is one call, in the function that holds it (nil at package
// level).
type peerCallSite struct {
	pkg  *guardPackage
	in   *peerFunc
	call *ast.CallExpr
}

func (s peerCallSite) pos() string {
	p := s.pkg.fset.Position(s.call.Pos())
	return p.Filename[strings.LastIndex(p.Filename, "/")+1:] + ":" + strconv.Itoa(p.Line)
}

// peerFrame is a function being read: what its parameters are bound to at
// one call, or nil args for the outermost function of a chain. There its
// parameters are read at each of its calls, or, when closed says why its
// calls are not followed, are holes.
type peerFrame struct {
	fn     *peerFunc
	args   map[*types.Var]peerArg
	closed string
}

// peerArg is the expression a parameter is bound to, in the caller's
// frame; nil expr is a hole (a variadic or a missing argument).
type peerArg struct {
	expr  ast.Expr
	frame *peerFrame
}

// errNeedCallers is the read of a parameter of the outermost function.
type errNeedCallers struct{ fn *peerFunc }

func (e errNeedCallers) Error() string { return "needs the callers of " + e.fn.obj.FullName() }

// errPeerStop is a read that gave up, at a place.
type errPeerStop struct{ at string }

func (e errPeerStop) Error() string { return e.at }

// peerCall is one method and path a DoPeer call reaches.
type peerCall struct {
	method, path string
	at           string // the DoPeer call, and the wrapper calls it came through
}

// peerCallResolver indexes the functions and calls of the packages read.
type peerCallResolver struct {
	funcs   map[string]*peerFunc      // by FullName
	callers map[string][]peerCallSite // by the callee's FullName
	asValue map[string]bool           // a function used other than in a call
	iface   map[string]bool           // method names an interface of a read package declares
	busy    map[any]bool              // what is being read now
	depth   int
}

func newPeerCallResolver(pkgs []guardPackage) *peerCallResolver {
	r := &peerCallResolver{
		funcs:   map[string]*peerFunc{},
		callers: map[string][]peerCallSite{},
		asValue: map[string]bool{},
		iface:   map[string]bool{},
		busy:    map[any]bool{},
	}
	for i := range pkgs {
		pkg := &pkgs[i]
		for _, file := range pkg.files {
			for _, decl := range file.Decls {
				if fd, ok := decl.(*ast.FuncDecl); ok && fd.Body != nil {
					if obj, ok := pkg.info.Defs[fd.Name].(*types.Func); ok {
						r.funcs[obj.FullName()] = &peerFunc{pkg: pkg, decl: fd, obj: obj}
					}
				}
			}
		}
	}
	for i := range pkgs {
		pkg := &pkgs[i]
		called := map[*ast.Ident]bool{}
		for _, file := range pkg.files {
			for _, decl := range file.Decls {
				var in *peerFunc
				if fd, ok := decl.(*ast.FuncDecl); ok {
					if obj, ok := pkg.info.Defs[fd.Name].(*types.Func); ok {
						in = r.funcs[obj.FullName()]
					}
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.CallExpr:
						if id := calleeIdent(n.Fun); id != nil {
							called[id] = true
							if f, ok := pkg.info.Uses[id].(*types.Func); ok {
								r.callers[f.FullName()] = append(r.callers[f.FullName()], peerCallSite{pkg: pkg, in: in, call: n})
							}
						}
					case *ast.InterfaceType:
						for _, m := range n.Methods.List {
							for _, name := range m.Names {
								r.iface[name.Name] = true
							}
						}
					}
					return true
				})
			}
		}
		for id, obj := range pkg.info.Uses {
			if f, ok := obj.(*types.Func); ok && !called[id] {
				r.asValue[f.FullName()] = true
			}
		}
	}
	return r
}

// calleeIdent is the name a call's function is written as: f, x.f, f[T].
func calleeIdent(fun ast.Expr) *ast.Ident {
	for {
		switch e := fun.(type) {
		case *ast.ParenExpr:
			fun = e.X
		case *ast.IndexExpr:
			fun = e.X
		case *ast.IndexListExpr:
			fun = e.X
		case *ast.Ident:
			return e
		case *ast.SelectorExpr:
			return e.Sel
		default:
			return nil
		}
	}
}

// peerCalls reads every call of the function doPeer names: the method and
// path of each, the places a read stopped (each with the DoPeer calls it
// stopped), and how many calls are forwards (a request that goes through
// the function stamp names).
func (r *peerCallResolver) peerCalls(doPeer, stamp string) (calls []peerCall, stops map[string][]string, forwards int) {
	stops = map[string][]string{}
	for _, site := range r.callers[doPeer] {
		at := site.pos()
		req, stop := r.requestOf(site, stamp)
		if stop != "" {
			stops[stop] = append(stops[stop], at)
			continue
		}
		if req.forward {
			forwards++
			continue
		}
		r.readChain(req, nil, "", at, &calls, stops)
	}
	sort.Slice(calls, func(i, j int) bool {
		if calls[i].at != calls[j].at {
			return calls[i].at < calls[j].at
		}
		return calls[i].method+" "+calls[i].path < calls[j].method+" "+calls[j].path
	})
	for _, at := range stops {
		sort.Strings(at)
	}
	return calls, stops, forwards
}

// peerRequest is the http.NewRequest a DoPeer call sends.
type peerRequest struct {
	in          *peerFunc
	method, url ast.Expr
	forward     bool
}

// requestOf finds the request a DoPeer call sends: a local variable of the
// calling function, set only by http.NewRequest or NewRequestWithContext.
// It is a forward when that function passes the variable to stamp.
func (r *peerCallResolver) requestOf(site peerCallSite, stamp string) (peerRequest, string) {
	if site.in == nil || len(site.call.Args) != 2 {
		return peerRequest{}, site.pos() + ": a DoPeer call outside a function"
	}
	info := site.pkg.info
	key := peerFuncKey(site.in.obj) + ": " + types.ExprString(site.call.Args[1])
	id, ok := ast.Unparen(site.call.Args[1]).(*ast.Ident)
	if !ok {
		return peerRequest{}, key + " (not a local request)"
	}
	v, ok := info.Uses[id].(*types.Var)
	if !ok || !site.in.declares(v) || site.in.isParam(v) {
		return peerRequest{}, key + " (not a local request)"
	}
	var req peerRequest
	found, other := 0, false
	ast.Inspect(site.in.decl.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); !ok || !refersTo(info, id, v) {
					continue
				}
				call, ok := ast.Unparen(n.Rhs[min(i, len(n.Rhs)-1)]).(*ast.CallExpr)
				f := calledFunc(info, call)
				if !ok || i != 0 || f == nil || f.Pkg() == nil || f.Pkg().Path() != "net/http" {
					other = true
					continue
				}
				switch {
				case f.Name() == "NewRequest" && len(call.Args) == 3:
					req.method, req.url = call.Args[0], call.Args[1]
				case f.Name() == "NewRequestWithContext" && len(call.Args) == 4:
					req.method, req.url = call.Args[1], call.Args[2]
				default:
					other = true
					continue
				}
				found++
			}
		case *ast.CallExpr:
			if f := calledFunc(info, n); f != nil && f.FullName() == stamp && len(n.Args) > 0 {
				if id, ok := ast.Unparen(n.Args[0]).(*ast.Ident); ok && refersTo(info, id, v) {
					req.forward = true
				}
			}
		}
		return true
	})
	if found != 1 || other {
		return peerRequest{}, key + " (not set by one http.NewRequest in this function)"
	}
	req.in = site.in
	return req, ""
}

// readChain reads req's method and URL in its function, bound to the
// calls in chain (each a call of the function before it). A parameter of
// the outermost function is read at each of its calls in turn; when they
// are not known (closed says why), the parameter is a hole, which stops
// the read only where the path or the method needs it.
func (r *peerCallResolver) readChain(req peerRequest, chain []peerCallSite, closed, at string, calls *[]peerCall, stops map[string][]string) {
	fns := []*peerFunc{req.in}
	for _, s := range chain {
		fns = append(fns, s.in)
	}
	frames := make([]*peerFrame, len(fns))
	frames[len(fns)-1] = &peerFrame{fn: fns[len(fns)-1], closed: closed}
	for i := len(fns) - 2; i >= 0; i-- {
		frames[i] = &peerFrame{fn: fns[i], args: bindPeerArgs(fns[i], chain[i].call, frames[i+1])}
	}
	where := at
	for _, s := range chain {
		where += " via " + s.pos()
	}
	methods, err := r.read(req.method, frames[0])
	var urls []peerShape
	if err == nil {
		urls, err = r.read(req.url, frames[0])
	}
	var need errNeedCallers
	var stop errPeerStop
	switch {
	case errors.As(err, &need):
		top := fns[len(fns)-1]
		name := top.obj.FullName()
		sites := r.callers[name]
		reason := ""
		switch {
		case top.obj.Exported():
			reason = "exported, so its callers may be outside the packages read"
		case r.asValue[name]:
			reason = "used as a value, so its callers are not known"
		case top.obj.Type().(*types.Signature).Recv() != nil && r.iface[top.obj.Name()]:
			reason = "an interface names a method of its name, so its callers are not known"
		case len(chain) >= peerChainCap:
			reason = "more wrappers deep than the guard follows"
		case len(sites) == 0:
			reason = "no caller in the packages read"
		}
		if reason != "" {
			r.readChain(req, chain, reason, at, calls, stops)
			return
		}
		for _, site := range sites {
			if site.in == nil || slices.Contains(fns, site.in) {
				key := peerFuncKey(top.obj) + ": called at package level or by itself"
				stops[key] = append(stops[key], where)
				continue
			}
			r.readChain(req, append(slices.Clip(chain), site), "", at, calls, stops)
		}
		return
	case errors.As(err, &stop):
		stops[stop.at] = append(stops[stop.at], where)
		return
	case err != nil:
		key := peerFuncKey(req.in.obj) + ": " + err.Error()
		stops[key] = append(stops[key], where)
		return
	}
	for _, m := range methods {
		method, mstop := peerMethod(m)
		if mstop != "" {
			stops[mstop] = append(stops[mstop], where)
			continue
		}
		for _, u := range urls {
			path, ustop := peerURLPath(u)
			if ustop != "" {
				stops[ustop] = append(stops[ustop], where)
				continue
			}
			c := peerCall{method: method, path: path, at: where}
			if !slices.Contains(*calls, c) {
				*calls = append(*calls, c)
			}
		}
	}
}

// bindPeerArgs binds fn's parameters to call's arguments, read in caller.
// A call whose arguments do not line up one to one (a variadic, f(g())
// with g of many results, a method expression) binds holes.
func bindPeerArgs(fn *peerFunc, call *ast.CallExpr, caller *peerFrame) map[*types.Var]peerArg {
	sig := fn.obj.Type().(*types.Signature)
	args := map[*types.Var]peerArg{}
	lined := len(call.Args) == sig.Params().Len()
	for i := 0; i < sig.Params().Len(); i++ {
		a := peerArg{frame: caller}
		if lined && !(sig.Variadic() && i == sig.Params().Len()-1) {
			a.expr = call.Args[i]
		}
		args[sig.Params().At(i)] = a
	}
	return args
}

// read is every way e, in frame f, reads as text.
func (r *peerCallResolver) read(e ast.Expr, f *peerFrame) ([]peerShape, error) {
	info := f.fn.pkg.info
	if tv, ok := info.Types[e]; ok && tv.Value != nil {
		if tv.Value.Kind() == constant.String {
			return []peerShape{{{text: constant.StringVal(tv.Value)}}}, nil
		}
		return r.hole(e, f), nil
	}
	r.depth++
	defer func() { r.depth-- }()
	if r.depth > peerReadCap {
		return r.hole(e, f), nil
	}
	switch e := e.(type) {
	case *ast.ParenExpr:
		return r.read(e.X, f)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			break
		}
		a, err := r.read(e.X, f)
		if err != nil {
			return nil, err
		}
		b, err := r.read(e.Y, f)
		if err != nil {
			return nil, err
		}
		return r.join(a, b, e, f)
	case *ast.Ident:
		v, ok := info.Uses[e].(*types.Var)
		if !ok {
			break
		}
		if f.fn.isParam(v) {
			if f.args == nil && f.closed != "" {
				return []peerShape{{{hole: true, at: peerFuncKey(f.fn.obj) + ": " + e.Name + " (" + f.closed + ")"}}}, nil
			}
			if f.args == nil {
				return nil, errNeedCallers{f.fn}
			}
			a := f.args[v]
			if a.expr == nil {
				return r.hole(e, f), nil
			}
			return r.read(a.expr, a.frame)
		}
		if f.fn.declares(v) {
			return r.readLocal(e, v, f)
		}
	case *ast.CallExpr:
		return r.readCall(e, f)
	}
	return r.hole(e, f), nil
}

// readLocal reads a local variable: every value it is set to in its
// function, then each += in order. One it cannot follow (set by a call of
// many results, by range, or through its address) is a hole.
func (r *peerCallResolver) readLocal(e *ast.Ident, v *types.Var, f *peerFrame) ([]peerShape, error) {
	key := struct {
		f *peerFrame
		v *types.Var
	}{f, v}
	if r.busy[key] {
		return r.hole(e, f), nil
	}
	r.busy[key] = true
	defer delete(r.busy, key)
	info := f.fn.pkg.info
	var sets, adds []ast.Expr
	opaque, zero, found := false, false, false
	ast.Inspect(f.fn.decl.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); !ok || !refersTo(info, id, v) {
					continue
				}
				found = true
				switch {
				case len(n.Lhs) != len(n.Rhs):
					opaque = true
				case n.Tok == token.ADD_ASSIGN:
					adds = append(adds, n.Rhs[i])
				case n.Tok == token.ASSIGN || n.Tok == token.DEFINE:
					sets = append(sets, n.Rhs[i])
				default:
					opaque = true
				}
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if !refersTo(info, name, v) {
					continue
				}
				found = true
				switch len(n.Values) {
				case 0:
					zero = true
				case len(n.Names):
					sets = append(sets, n.Values[i])
				default:
					opaque = true
				}
			}
		case *ast.RangeStmt:
			for _, x := range []ast.Expr{n.Key, n.Value} {
				if id, ok := x.(*ast.Ident); ok && refersTo(info, id, v) {
					found, opaque = true, true
				}
			}
		case *ast.UnaryExpr:
			if id, ok := ast.Unparen(n.X).(*ast.Ident); ok && n.Op == token.AND && refersTo(info, id, v) {
				opaque = true
			}
		}
		return true
	})
	if !found || opaque {
		return r.hole(e, f), nil
	}
	var out []peerShape
	if zero {
		out = append(out, peerShape{{text: ""}})
	}
	for _, x := range sets {
		s, err := r.read(x, f)
		if err != nil {
			return nil, err
		}
		out = append(out, s...)
	}
	for _, x := range adds {
		s, err := r.read(x, f)
		if err != nil {
			return nil, err
		}
		more, err := r.join(out, s, e, f)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return r.capped(out, e, f)
}

// readCall reads a conversion to string, fmt.Sprintf with a constant
// format, and a function of a read package that returns one string (every
// return, its parameters bound to the call). Any other call is a hole.
func (r *peerCallResolver) readCall(call *ast.CallExpr, f *peerFrame) ([]peerShape, error) {
	info := f.fn.pkg.info
	if tv, ok := info.Types[call.Fun]; ok && tv.IsType() && len(call.Args) == 1 {
		return r.read(call.Args[0], f)
	}
	fn := calledFunc(info, call)
	if fn == nil {
		return r.hole(call, f), nil
	}
	if fn.Pkg() != nil && fn.Pkg().Path() == "fmt" && fn.Name() == "Sprintf" {
		return r.readSprintf(call, f)
	}
	callee := r.funcs[fn.FullName()]
	sig := fn.Type().(*types.Signature)
	if callee == nil || r.busy[callee] || sig.Results().Len() != 1 || !types.Identical(sig.Results().At(0).Type().Underlying(), types.Typ[types.String]) {
		return r.hole(call, f), nil
	}
	r.busy[callee] = true
	defer delete(r.busy, callee)
	frame := &peerFrame{fn: callee, args: bindPeerArgs(callee, call, f)}
	var out []peerShape
	var err error
	ast.Inspect(callee.decl.Body, func(n ast.Node) bool {
		if err != nil {
			return false
		}
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			if len(n.Results) != 1 {
				out = append(out, r.hole(call, f)...)
				return false
			}
			var s []peerShape
			if s, err = r.read(n.Results[0], frame); err == nil {
				out = append(out, s...)
			}
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return r.hole(call, f), nil
	}
	return r.capped(out, call, f)
}

// readSprintf reads fmt.Sprintf with a constant format: %s and %v take
// the argument's reading, any other verb is a hole.
func (r *peerCallResolver) readSprintf(call *ast.CallExpr, f *peerFrame) ([]peerShape, error) {
	info := f.fn.pkg.info
	if len(call.Args) == 0 {
		return r.hole(call, f), nil
	}
	tv, ok := info.Types[call.Args[0]]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return r.hole(call, f), nil
	}
	format, args := constant.StringVal(tv.Value), call.Args[1:]
	out := []peerShape{{}}
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			for i := range out {
				out[i] = append(slices.Clip(out[i]), peerPart{text: lit.String()})
			}
			lit.Reset()
		}
	}
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			lit.WriteByte(format[i])
			continue
		}
		j := i + 1
		for j < len(format) && strings.IndexByte("+-# 0123456789.[]", format[j]) >= 0 {
			j++
		}
		if j >= len(format) || format[j] == '*' {
			return r.hole(call, f), nil
		}
		i = j
		if format[j] == '%' {
			lit.WriteByte('%')
			continue
		}
		flush()
		if len(args) == 0 {
			return r.hole(call, f), nil
		}
		a := args[0]
		args = args[1:]
		s := r.hole(a, f)
		if format[j] == 's' || format[j] == 'v' {
			var err error
			if s, err = r.read(a, f); err != nil {
				return nil, err
			}
		}
		var err error
		if out, err = r.join(out, s, call, f); err != nil {
			return nil, err
		}
	}
	flush()
	return out, nil
}

// join is every a followed by every b.
func (r *peerCallResolver) join(a, b []peerShape, e ast.Expr, f *peerFrame) ([]peerShape, error) {
	if len(a)*len(b) > peerShapeCap {
		return nil, errPeerStop{at: peerFuncKey(f.fn.obj) + ": " + types.ExprString(e) + " (more ways than the guard reads)"}
	}
	var out []peerShape
	for _, x := range a {
		for _, y := range b {
			out = append(out, append(slices.Clip(x), y...))
		}
	}
	return out, nil
}

func (r *peerCallResolver) capped(out []peerShape, e ast.Expr, f *peerFrame) ([]peerShape, error) {
	if len(out) > peerShapeCap {
		return nil, errPeerStop{at: peerFuncKey(f.fn.obj) + ": " + types.ExprString(e) + " (more ways than the guard reads)"}
	}
	return out, nil
}

func (r *peerCallResolver) hole(e ast.Expr, f *peerFrame) []peerShape {
	return []peerShape{{{hole: true, at: peerFuncKey(f.fn.obj) + ": " + types.ExprString(e)}}}
}

// isParam reports whether v is one of fn's parameters (not its receiver).
func (fn *peerFunc) isParam(v *types.Var) bool {
	params := fn.obj.Type().(*types.Signature).Params()
	for i := 0; i < params.Len(); i++ {
		if params.At(i) == v {
			return true
		}
	}
	return false
}

// declares reports whether v is declared inside fn (a local, a receiver,
// or a parameter of a closure in it).
func (fn *peerFunc) declares(v *types.Var) bool {
	return v.Pkg() == fn.obj.Pkg() && v.Pos() >= fn.decl.Pos() && v.Pos() < fn.decl.End()
}

func refersTo(info *types.Info, id *ast.Ident, v *types.Var) bool {
	return info.Defs[id] == types.Object(v) || info.Uses[id] == types.Object(v)
}

// calledFunc is the function or method a call names, or nil.
func calledFunc(info *types.Info, call *ast.CallExpr) *types.Func {
	if call == nil {
		return nil
	}
	if id := calleeIdent(call.Fun); id != nil {
		f, _ := info.Uses[id].(*types.Func)
		return f
	}
	return nil
}

// peerFuncKey names a function the way unresolvedPeerCalls does:
// "cluster.(*Cluster).leaderGet", "cluster.postPeerJSON".
func peerFuncKey(f *types.Func) string {
	name := f.Name()
	if recv := f.Type().(*types.Signature).Recv(); recv != nil {
		name = "(" + types.TypeString(recv.Type(), func(*types.Package) string { return "" }) + ")." + name
	}
	if f.Pkg() == nil {
		return name
	}
	return f.Pkg().Name() + "." + name
}

// peerMethod reads a method shape: one constant, or the stop at its hole.
func peerMethod(s peerShape) (method, stop string) {
	var b strings.Builder
	for _, p := range s {
		if p.hole {
			return "", p.at
		}
		b.WriteString(p.text)
	}
	if b.Len() == 0 {
		return "", "an empty method"
	}
	return b.String(), ""
}

// peerURLPath reads the path a URL shape names, each hole after the path
// starts standing for one segment ("x"). The scheme and host may be
// holes; the read stops at a hole where the path starts, or when two
// holes come before it (one of them may be the path).
func peerURLPath(s peerShape) (path, stop string) {
	const mark = "\x00"
	var b strings.Builder
	var holes []string
	for _, p := range s {
		if p.hole {
			b.WriteString(mark)
			holes = append(holes, p.at)
			continue
		}
		b.WriteString(p.text)
	}
	text := b.String()
	skipped := 0
	if i := strings.Index(text, "://"); i >= 0 && !strings.Contains(text[:i], "/") {
		skipped += strings.Count(text[:i], mark)
		text = text[i+3:]
	}
	slash := strings.Index(text, "/")
	if slash < 0 {
		if len(holes) == 0 {
			return "", "a URL with no path: " + s.String()
		}
		return "", holes[len(holes)-1]
	}
	if n := strings.Count(text[:slash], mark); skipped+n > 1 {
		return "", holes[skipped+n-1]
	}
	path = text[slash:]
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	return strings.ReplaceAll(path, mark, "x"), ""
}

func (s peerShape) String() string {
	var b strings.Builder
	for _, p := range s {
		if p.hole {
			b.WriteString("{" + p.at + "}")
		} else {
			b.WriteString(p.text)
		}
	}
	return b.String()
}
