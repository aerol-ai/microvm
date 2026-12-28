package cluster

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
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

// unresolvedPeerCalls is each place the guard stops reading a DoPeer
// call's method or path (peer_call_paths_test.go), with why the call
// reaches a route a node may call as itself. The key is the stop the
// guard prints: "function: expression", or "function: why its callers
// are not known". A new stop fails the guard until a reviewer adds it, or
// makes the path constant; an entry that no longer stops anything fails
// too.
var unresolvedPeerCalls = map[string]string{
	// The fan-out keeps each peer's client and endpoint in a
	// secretPushTarget; the one place that sets endpoint, in the same
	// function, is the peer's base plus PublicInternalSecretPath.
	"cluster.pushSecretBlobToPeersLookupDialUntil: target.endpoint": "POST " + PublicInternalSecretPath + ": the internal route that stores a sandbox's sealed secret blob on a recipient node",
}

const (
	doPeerFullName       = clusterImportPath + ".DoPeer"
	stampForwardFullName = clusterImportPath + ".StampForward"
)

// The static half of the self-call rule (#2015, #2420): the guard reads
// the method and path of every DoPeer call in the packages that hold a
// peer client (peerClientPackages), through wrappers and helpers, and
// checks each against the route table the peer uses (routetable
// PeerReaches): a node's own call must reach a row that names Peer. A
// forward (the request goes through StampForward) carries the caller's
// own request and is the receiver's to check (#2406). Every self-call row
// (a customer row that names Peer) must be reached by a call, so the call
// sites and the table agree both ways.
func TestNodeSelfCallPathsGuard(t *testing.T) {
	pkgs := peerClientPackages(t)
	r := newPeerCallResolver(pkgs)
	sites := r.callers[doPeerFullName]
	calls, stops, forwards := r.peerCalls(doPeerFullName, stampForwardFullName)
	for _, want := range []string{clusterImportPath, apiImportPath + "/clusterlist", apiImportPath + "/v1"} {
		found := false
		for _, site := range sites {
			found = found || site.pkg.path == want
		}
		if !found {
			t.Errorf("the guard found no DoPeer call in %s, which makes them (read %d packages)", want, len(pkgs))
		}
	}
	if len(calls) == 0 || forwards == 0 {
		t.Fatalf("read %d calls and %d forwards from %d DoPeer calls: the reader is broken", len(calls), forwards, len(sites))
	}
	named := map[string]bool{}
	for _, c := range calls {
		req := httptest.NewRequest(c.method, "https://peer.invalid"+c.path, nil)
		l, pattern, row, ok := routetable.PeerReaches(req)
		switch {
		case !ok:
			t.Errorf("%s: %s %s reaches no route on a peer's internal listener: a typo, or a route that moved", c.at, c.method, c.path)
		case !row.Allows(routetable.Peer):
			t.Errorf("%s: %s %s reaches %s (%s), whose row does not name Peer: the peer refuses a node's own call there", c.at, c.method, c.path, pattern, l)
		case l == routetable.API && row.Allows(routetable.Customer):
			named[pattern] = true
		}
		if testing.Verbose() {
			t.Logf("%s: %s %s -> %s %s", c.at, c.method, c.path, l, pattern)
		}
	}
	for stop, at := range stops {
		if _, ok := unresolvedPeerCalls[stop]; !ok {
			t.Errorf("%s: the guard cannot read this peer call's method or path past %q; make it constant, or add it to unresolvedPeerCalls with why the call reaches a route a node may call", strings.Join(at, ", "), stop)
		}
	}
	for stop, why := range unresolvedPeerCalls {
		if _, ok := stops[stop]; !ok {
			t.Errorf("unresolvedPeerCalls names %q, where no read stops now: remove it", stop)
		}
		if strings.TrimSpace(why) == "" {
			t.Errorf("unresolvedPeerCalls %q says nothing", stop)
		}
	}
	for _, p := range routetable.Patterns(routetable.API) {
		row, _ := routetable.Lookup(routetable.API, p)
		if row.Allows(routetable.Peer) && row.Allows(routetable.Customer) && !named[p] {
			t.Errorf("%s is a self-call row, but no DoPeer call reaches it: drop selfCall from its row", p)
		}
	}
	t.Logf("%d DoPeer calls: %d method and path pairs, %d forwards, %d reviewed stops", len(sites), len(calls), forwards, len(stops))
}

// The reader itself, on a fixture: it reads a literal, a folded constant,
// fmt.Sprintf, a helper's return with its += query, a wrapper's
// parameters through two calls, and skips a forward; it stops at a
// request's own path, a field, an exported wrapper, a wrapper used as a
// value, a request passed in, and a method it cannot read.
func TestPeerCallResolver(t *testing.T) {
	src := `package x

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const prefix = "/v1"

const nodesPath = prefix + "/nodes/"

func DoPeer(*http.Client, *http.Request) (*http.Response, error) { return nil, nil }

func StampForward(*http.Request) {}

type member struct{ InternalURL string }

func literal(m member) {
	req, _ := http.NewRequest(http.MethodGet, strings.TrimRight(m.InternalURL, "/")+"/v1/literal?x=1", nil)
	DoPeer(nil, req)
}

func folded(base, id string) {
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, base+nodesPath+url.PathEscape(id)+"/move", nil)
	DoPeer(nil, req)
}

func sprintf(base, id string) {
	req, _ := http.NewRequest("DELETE", fmt.Sprintf("%s/v1/sprintf/%s", base, id), nil)
	DoPeer(nil, req)
}

func nodePath(id string, force bool) string {
	p := nodesPath + url.PathEscape(id)
	if force {
		p += "?force=true"
	}
	return p
}

func wrapper(base, method, path string) {
	req, _ := http.NewRequest(method, base+path, nil)
	DoPeer(nil, req)
}

func outer(base, path string) { wrapper(base, http.MethodGet, path) }

func callers(base, id string) {
	wrapper(base, http.MethodDelete, nodePath(id, true))
	outer(base, prefix+"/outer")
}

func forward(base string, in *http.Request) {
	req, _ := http.NewRequest(in.Method, base+in.URL.RequestURI(), nil)
	StampForward(req)
	DoPeer(nil, req)
}

func fromRequest(base string, in *http.Request) {
	req, _ := http.NewRequest(http.MethodGet, base+in.URL.RequestURI(), nil)
	DoPeer(nil, req)
}

type target struct{ endpoint string }

func field(t target) {
	req, _ := http.NewRequest(http.MethodGet, t.endpoint, nil)
	DoPeer(nil, req)
}

func Exported(base, path string) {
	req, _ := http.NewRequest(http.MethodGet, base+path, nil)
	DoPeer(nil, req)
}

func asValue(base, path string) {
	req, _ := http.NewRequest(http.MethodGet, base+path, nil)
	DoPeer(nil, req)
}

var _ = asValue

func passed(req *http.Request) { DoPeer(nil, req) }

func methodHole(base string, in *http.Request) {
	req, _ := http.NewRequest(in.Method, base+"/v1/m", nil)
	DoPeer(nil, req)
}

func use() { Exported("", "/v1/e") }
`
	dir := t.TempDir()
	path := filepath.Join(dir, "x.go")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go command is needed to read export data: %v", err)
	}
	out, err := exec.Command(gobin, "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", "context", "fmt", "net/http", "net/url", "strings").Output()
	if err != nil {
		t.Fatalf("go list -export: %v", err)
	}
	exports := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if p, file, ok := strings.Cut(line, "\t"); ok && file != "" {
			exports[p] = file
		}
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := guardPackage{path: "example.com/x", dir: dir, fset: fset, files: []*ast.File{f}, info: typeCheckGuardFiles(t, fset, "example.com/x", []*ast.File{f}, exports)}
	r := newPeerCallResolver([]guardPackage{pkg})
	calls, stops, forwards := r.peerCalls("example.com/x.DoPeer", "example.com/x.StampForward")
	var got []string
	for _, c := range calls {
		got = append(got, c.at+" "+c.method+" "+c.path)
	}
	want := []string{
		"x.go:23 GET /v1/literal",
		"x.go:28 POST /v1/nodes/x/move",
		"x.go:33 DELETE /v1/sprintf/x",
		"x.go:46 via x.go:49 via x.go:53 GET /v1/outer",
		"x.go:46 via x.go:52 DELETE /v1/nodes/x",
	}
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}
	if forwards != 1 {
		t.Errorf("forwards = %d, want 1", forwards)
	}
	var gotStops []string
	for stop, at := range stops {
		gotStops = append(gotStops, strings.Join(at, ",")+" "+stop)
	}
	sort.Strings(gotStops)
	wantStops := []string{
		"x.go:64 x.fromRequest: in.URL.RequestURI()",
		"x.go:71 x.field: t.endpoint",
		"x.go:76 x.Exported: path (exported, so its callers may be outside the packages read)",
		"x.go:81 x.asValue: path (used as a value, so its callers are not known)",
		"x.go:86 x.passed: req (not a local request)",
		"x.go:90 x.methodHole: in.Method",
	}
	if !slices.Equal(gotStops, wantStops) {
		t.Errorf("stops:\n got %q\nwant %q", gotStops, wantStops)
	}
}

// peerURLPath reads the path out of a URL's shape, and stops where the
// path starts on a hole.
func TestPeerURLPath(t *testing.T) {
	h := func(at string) peerPart { return peerPart{hole: true, at: at} }
	c := func(s string) peerPart { return peerPart{text: s} }
	for _, tc := range []struct {
		shape      peerShape
		path, stop string
	}{
		{shape: peerShape{h("base"), c("/v1/a?b=c")}, path: "/v1/a"},
		{shape: peerShape{c("https://"), h("host"), c(":7002/v1/a/"), h("id"), c("/b#f")}, path: "/v1/a/x/b"},
		{shape: peerShape{c("/v1/a")}, path: "/v1/a"},
		{shape: peerShape{c("https://peer:7002/v1/a")}, path: "/v1/a"},
		{shape: peerShape{h("base"), h("path")}, stop: "path"},
		{shape: peerShape{h("base"), h("path"), c("/move")}, stop: "path"},
		{shape: peerShape{h("endpoint")}, stop: "endpoint"},
		{shape: peerShape{c("peer")}, stop: "a URL with no path: peer"},
	} {
		path, stop := peerURLPath(tc.shape)
		if path != tc.path || stop != tc.stop {
			t.Errorf("peerURLPath(%s) = %q, %q; want %q, %q", tc.shape, path, stop, tc.path, tc.stop)
		}
	}
	if m, stop := peerMethod(peerShape{c("GE"), c("T")}); m != "GET" || stop != "" {
		t.Errorf("peerMethod = %q, %q", m, stop)
	}
	if m, stop := peerMethod(peerShape{}); m != "" || stop != "an empty method" {
		t.Errorf("peerMethod(empty) = %q, %q", m, stop)
	}
}
