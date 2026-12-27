package cluster

import (
	"bytes"
	"errors"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/routetable"
)

// The sender's check (#2015): a call this node sends as itself is flagged
// only on a customer route whose row does not name Peer. A forward, a
// peer route, a listed route and a path with no route are not.
func TestCheckNodeSelfCall(t *testing.T) {
	for _, tc := range []struct {
		method, target, marker string
		route                  string // "" is not flagged
	}{
		{http.MethodGet, "/v1/cluster/members", "", ""},
		{http.MethodGet, "/v1/cluster/leader", "", ""},
		{http.MethodGet, "/v1/capacity", "", ""},
		{http.MethodDelete, "/v1/cluster/members/wkr-1", "", ""},
		{http.MethodGet, "/v1/cluster/nodes/wkr-1", "", ""},
		{http.MethodDelete, "/v1/cluster/nodes/wkr-1", "", ""},
		{http.MethodPost, "/v1/cluster/nodes/wkr-1/move", "", ""},
		{http.MethodPost, "/v1/cluster/internal/apply", "", ""},
		{http.MethodPost, InternalAPIPath, "", ""},
		{http.MethodGet, "/v1/no-such-route", "", ""},
		{http.MethodPost, "/v1/sandboxes", "1", ""},
		{http.MethodGet, "/v1/sandboxes/sb-1", "1", ""},
		{http.MethodPost, "/v1/sandboxes", "", "POST /v1/sandboxes"},
		{http.MethodGet, "/v1/sandboxes/sb-1", "", "GET /v1/sandboxes/{id}"},
		{http.MethodGet, "/v1/sandboxes/sb-1", "true", "GET /v1/sandboxes/{id}"},
		{http.MethodPost, "/v1/cluster/nodes/wkr-1/drain", "", "POST /v1/cluster/nodes/{id}/drain"},
		{http.MethodPost, "/daytona/sandbox", "", "POST /daytona/sandbox"},
	} {
		req := httptest.NewRequest(tc.method, "https://peer.invalid"+tc.target, nil)
		if tc.marker != "" {
			req.Header.Set(HeaderForwarded, tc.marker)
		}
		route, err := checkNodeSelfCall(req)
		if route != tc.route || (err != nil) != (tc.route != "") || (err != nil && !errors.Is(err, ErrUnlistedNodeCall)) {
			t.Errorf("%s %s (marker %q) = %q, %v; want %q", tc.method, tc.target, tc.marker, route, err, tc.route)
		}
	}
	if route, err := checkNodeSelfCall(nil); route != "" || err != nil {
		t.Fatalf("checkNodeSelfCall(nil) = %q, %v", route, err)
	}
}

// DoPeer counts and logs a call the peer refuses, and sends it all the
// same: the check can never stop a production call. A listed call and a
// forward count nothing.
func TestDoPeerCountsUnlistedNodeCalls(t *testing.T) {
	const route = "POST /daytona/sandbox" // no cluster code calls it
	t.Cleanup(func() { unlistedNodeCalls.Delete(route) })
	var logs bytes.Buffer
	old := unlistedNodeCallLogger
	unlistedNodeCallLogger = func() *slog.Logger { return slog.New(slog.NewTextHandler(&logs, nil)) }
	t.Cleanup(func() { unlistedNodeCallLogger = old })
	unlistedNodeCallLog.Reset()

	var served int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { served++ }))
	defer srv.Close()
	send := func(method, path, marker string) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if marker != "" {
			req.Header.Set(HeaderForwarded, marker)
		}
		resp, err := DoPeer(srv.Client(), req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		resp.Body.Close()
	}
	before := UnlistedNodeCalls()[route]
	send(http.MethodPost, "/daytona/sandbox", "")
	if served != 1 || UnlistedNodeCalls()[route] != before+1 {
		t.Fatalf("served %d, counted %d: the call must go and be counted once", served, UnlistedNodeCalls()[route]-before)
	}
	for _, want := range []string{"sending a peer a call it refuses", `route="POST /daytona/sandbox"`, "path=/daytona/sandbox"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log %q lacks %q", logs.String(), want)
		}
	}
	send(http.MethodPost, "/daytona/sandbox", "1")
	send(http.MethodGet, "/v1/capacity", "")
	if served != 3 || UnlistedNodeCalls()[route] != before+1 {
		t.Fatalf("served %d, counted %d: a forward and a listed call count nothing", served, UnlistedNodeCalls()[route]-before)
	}
}

// selfCallPath is one constant path in the packages that call DoPeer.
type selfCallPath struct {
	// self is the self-call rows a node reaches with this path as itself;
	// each must be a customer row that names Peer (routetable selfCall).
	self []string
	// why says what the path is; for a path with no self, why it is not
	// a node's own call.
	why string
}

// selfCallPaths is every constant "/v1/" path, other than the
// cluster-internal ones, in the non-test code of the packages that call
// DoPeer (this package, and pkg/api's that do), with what it is. A peer
// refuses a node's own call to a customer route whose row does not name
// Peer, so a new path fails the guard until a reviewer decides which it
// is. An entry no code uses fails too.
var selfCallPaths = map[string]selfCallPath{
	"/v1/cluster/members":  {self: []string{"GET /v1/cluster/members"}, why: "Agent.Members"},
	"/v1/cluster/members/": {self: []string{"DELETE /v1/cluster/members/{id}"}, why: "Agent.RemoveMember (its own id), and a follower's forwardRemoveMemberToLeader"},
	"/v1/cluster/leader":   {self: []string{"GET /v1/cluster/leader"}, why: "Agent.Leader"},
	"/v1/capacity":         {self: []string{"GET /v1/capacity"}, why: "a server's capacity-lease loop reads each owner (fetchCapacitySnapshot)"},
	"/v1/cluster/nodes/": {self: []string{"GET /v1/cluster/nodes/{id}", "DELETE /v1/cluster/nodes/{id}"},
		why: "Agent.NodeDetail (its own id) and a follower's forwardDeleteNodeToLeader; also the prefix of the leader's commands to a node (/move, /upgrade, /restore-holds), which are cluster.internal"},
	"/v1/join":                                   {why: "the join listener's route, not the API's: a joining machine sends it with a join token"},
	"/v1/join/cluster-info":                      {why: "the join listener's route, not the API's"},
	"/v1/join/preflight":                         {why: "the join listener's route, not the API's"},
	"/v1/join/by-certificate":                    {why: "the join listener's route, not the API's"},
	"/v1/cluster/join-tokens":                    {why: "internal/nodejoin calls it on its own node's API with the node-local token: an operator's call, not a node's"},
	"/v1/cluster/adopt":                          {why: "internal/nodejoin calls it on its own node's API with the node-local token: an operator's call, not a node's"},
	"/v1/cluster/wasm-migrate":                   {why: "the operator's route; this package only names it"},
	"/v1/sandboxes":                              {why: "the list fan-out sends the caller's request on, with StampForward's marker"},
	"/v1/snapshots":                              {why: "the snapshot list fan-out sends the caller's request on, with StampForward's marker"},
	"/v1/sandboxes/{id}/sessions":                {why: "a mux pattern pkg/api/v1 registers"},
	"/v1/sandboxes/{id}/sessions/{path...}":      {why: "a mux pattern pkg/api/v1 registers"},
	"/v1/sandboxes/{id}/toolbox":                 {why: "a mux pattern pkg/api/v1 registers"},
	"/v1/sandboxes/{id}/toolbox/{path...}":       {why: "a mux pattern pkg/api/v1 registers"},
	"/v1/cluster/upgrade/signing/start":          {why: "a path the handler reads off its own request (server_signing.go)"},
	"/v1/cluster/upgrade/signing/end-old-tokens": {why: "a path the handler reads off its own request (server_signing.go)"},
}

const doPeerFullName = "github.com/aerol-ai/microvm/internal/cluster.DoPeer"

// The static half of the self-call rule (#2015): every constant path the
// DoPeer packages hold is on selfCallPaths, each self-call it names is a
// customer row that names Peer, and every such row is named by a path, so
// the call sites and the list agree both ways. It reads types, so a path
// built from constants ("/v1" + "/capacity", a named constant) counts as
// its value.
func TestNodeSelfCallPathsGuard(t *testing.T) {
	pkgs := typeCheckForGuard(t, ".", "../../pkg/api/...")
	found, scanned := peerPathConstants(pkgs, doPeerFullName)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, dir := range scanned {
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, filepath.ToSlash(rel))
	}
	for _, want := range []string{"internal/cluster", "pkg/api/clusterlist", "pkg/api/v1"} {
		if !slices.Contains(dirs, want) {
			t.Errorf("the guard did not scan %s, which calls DoPeer (scanned %v)", want, dirs)
		}
	}
	for path, at := range found {
		if _, ok := selfCallPaths[path]; !ok {
			t.Errorf("%s: %q is a /v1/ path in a package that calls DoPeer; add it to selfCallPaths: a self-call row it reaches as a node, or why it is not a node's own call", strings.Join(at, ", "), path)
		}
	}
	named := map[string]bool{}
	for path, entry := range selfCallPaths {
		if _, ok := found[path]; !ok {
			t.Errorf("selfCallPaths names %q, which no code in the DoPeer packages holds: remove it", path)
		}
		if entry.why == "" {
			t.Errorf("selfCallPaths %q says nothing", path)
		}
		for _, p := range entry.self {
			named[p] = true
			row, ok := routetable.Lookup(routetable.API, p)
			if !ok || !row.Allows(routetable.Peer) || !row.Allows(routetable.Customer) {
				t.Errorf("selfCallPaths %q reaches %s, which is not a customer row that names Peer (routetable selfCall): the peer refuses it", path, p)
			}
			if !strings.HasPrefix(strings.SplitN(p, " ", 2)[1], strings.TrimSuffix(path, "/")) {
				t.Errorf("selfCallPaths %q names %s, which it is not a path of", path, p)
			}
		}
	}
	for _, p := range routetable.Patterns(routetable.API) {
		row, _ := routetable.Lookup(routetable.API, p)
		if row.Allows(routetable.Peer) && row.Allows(routetable.Customer) && !named[p] {
			t.Errorf("%s is a self-call row, but no path in the DoPeer packages reaches it: drop selfCall from its row", p)
		}
	}
}

// peerPathConstants lists, by value, where each constant string that is a
// "/v1/" path outside /v1/cluster/internal/ appears in the packages of pkgs
// that use the function doPeer names, and which packages it read. A
// constant expression counts once, at its widest: "/v1" + "/x" is
// "/v1/x", not its parts.
func peerPathConstants(pkgs []guardPackage, doPeer string) (found map[string][]string, scanned []string) {
	found = map[string][]string{}
	for _, pkg := range pkgs {
		calls := false
		for _, obj := range pkg.info.Uses {
			if f, ok := obj.(*types.Func); ok && f.FullName() == doPeer {
				calls = true
				break
			}
		}
		if !calls {
			continue
		}
		scanned = append(scanned, pkg.dir)
		for _, file := range pkg.files {
			ast.Inspect(file, func(n ast.Node) bool {
				e, ok := n.(ast.Expr)
				if !ok {
					return true
				}
				tv, ok := pkg.info.Types[e]
				if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
					return true
				}
				if s := constant.StringVal(tv.Value); strings.HasPrefix(s, "/v1/") && !strings.HasPrefix(s, "/v1/cluster/internal/") {
					pos := pkg.fset.Position(e.Pos())
					found[s] = append(found[s], filepath.Base(pos.Filename)+":"+strconv.Itoa(pos.Line))
				}
				return false
			})
		}
	}
	for _, at := range found {
		sort.Strings(at)
	}
	sort.Strings(scanned)
	return found, scanned
}

// The scanner itself: it finds a literal, a named constant, a constant
// folded from parts and a format string, each at its widest, skips the
// cluster-internal prefix and other roots, and reads only a package that
// uses DoPeer.
func TestPeerPathConstantsScanner(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"x/calls.go": `package x

import "fmt"

const prefix = "/v1"

const named = "/v1/named"

func DoPeer(string) {}

func calls(id string) {
	DoPeer("/v1/literal")
	DoPeer(prefix + "/folded")
	DoPeer(prefix + "/folded/" + id)
	DoPeer(named)
	DoPeer(fmt.Sprintf("/v1/format/%s", id))
	DoPeer("/v1/cluster/internal/skipped")
	DoPeer("/v2/skipped")
	DoPeer(prefix)
}
`,
		"y/other.go": `package y

func other() string { return "/v1/not-a-dopeer-package" }
`,
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go command is needed to read export data: %v", err)
	}
	out, err := exec.Command(gobin, "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", "fmt").Output()
	if err != nil {
		t.Fatalf("go list -export: %v", err)
	}
	exports := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if path, file, ok := strings.Cut(line, "\t"); ok && file != "" {
			exports[path] = file
		}
	}
	var pkgs []guardPackage
	for _, name := range []string{"x/calls.go", "y/other.go"} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(files[name]), 0o600); err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		importPath := "example.com/" + filepath.Dir(name)
		pkgs = append(pkgs, guardPackage{dir: filepath.Dir(path), fset: fset, files: []*ast.File{f}, info: typeCheckGuardFiles(t, fset, importPath, []*ast.File{f}, exports)})
	}
	found, scanned := peerPathConstants(pkgs, "example.com/x.DoPeer")
	var got []string
	for path, at := range found {
		got = append(got, path+"@"+strings.Join(at, ","))
	}
	sort.Strings(got)
	want := []string{
		"/v1/folded/@calls.go:14",
		"/v1/folded@calls.go:13",
		"/v1/format/%s@calls.go:16",
		"/v1/literal@calls.go:12",
		"/v1/named@calls.go:15,calls.go:7",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("found %v, want %v", got, want)
	}
	if len(scanned) != 1 || filepath.Base(scanned[0]) != "x" {
		t.Fatalf("scanned %v, want only the package that uses DoPeer", scanned)
	}
}
