package api

import (
	"context"
	"crypto/tls"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// The "Aerol cannot" walk (plans/managed-sandbox-plane.md 5.4, Phase 4
// exit): one row per thing 5.4 says Aerol cannot do, each naming the
// route, path or channel its proofs use. Aerol runs the control cell and
// holds the cell's PAT and the orchestrator's CA, so a proof is a refusal
// on the customer's side: a gateway or worker, a key only the customer
// holds, or the link's own rules. Nothing here leans on the cell refusing
// on its own.
//
// A proof in this package runs inside the walk. A proof in another
// package cannot be called from here, so the walk checks that its test is
// still there with no build tag, so plain `go test` runs it in CI.

// aerolProof is one test that proves a row. dir is its package folder from
// the repo root; run is set for a test in this package, which the walk
// runs.
type aerolProof struct {
	dir  string
	name string
	run  func(*testing.T)
}

// aerolCannotRow is one thing 5.4 says Aerol cannot do.
type aerolCannotRow struct {
	// line is the plan's words.
	line string
	// via is the route, path or channel the proofs exercise.
	via    string
	proofs []aerolProof
}

func here(name string, run func(*testing.T)) aerolProof {
	return aerolProof{dir: "pkg/api", name: name, run: run}
}

func elsewhere(dir, name string) aerolProof { return aerolProof{dir: dir, name: name} }

// reach is the walk's run for one "never" item: the cell's calls for it
// are refused on a remote worker (TestCellCannotReachSandboxData).
func reach(item string) aerolProof {
	return here("TestCellCannotReachSandboxData", func(t *testing.T) { cellCannotReach(t, item) })
}

func aerolCannotRows() []aerolCannotRow {
	return []aerolCannotRow{
		{
			line: "open the data ring",
			via:  "the control ring on the cell's servers; the remote join's answer",
			proofs: []aerolProof{
				elsewhere("internal/service", "TestControlNodeSealsNoData"),
				elsewhere("internal/service", "TestSealedBindingAcrossTheSplit"),
				elsewhere("internal/config", "TestCheckDataRing"),
				elsewhere("internal/config", "TestLoadRemoteDataRing"),
			},
		},
		{
			line: "sign a sandbox token",
			via:  "POST /v1/sandboxes/{id}/toolbox/process/execute with a token a key the cell added signed",
			proofs: []aerolProof{
				here("TestAddedKeyTokenCannotExec", TestAddedKeyTokenCannotExec),
				elsewhere("internal/service", "TestRemoteCellTokens"),
				elsewhere("internal/service", "TestCellAddedKeyRefused"),
			},
		},
		{
			line: "sign a cloud-identity token",
			via:  "the gateways' JWKS; the cell's own sign, rotate and JWKS calls",
			proofs: []aerolProof{
				elsewhere("internal/service", "TestCellAddedIdentityKeyRefused"),
				elsewhere("internal/service", "TestRemoteServerKeepsNoIdentityKey"),
			},
		},
		{
			line: "call a sandbox data route",
			via:  "every SandboxData route of the API, from the cell's certificate, the operator's token and the cell's PAT",
			proofs: []aerolProof{
				// The wall over every route, and the route table it reads:
				// every route has a row, and no SandboxData row lets the
				// orchestrator in. Run here, so a rename fails the walk.
				here("TestOrchestratorWallOverEveryRoute", TestOrchestratorWallOverEveryRoute),
				here("TestRouteTableRules", TestRouteTableRules),
				here("TestRouteTableCoversEveryRoute", TestRouteTableCoversEveryRoute),
				here("TestOperatorTokenThroughTheCellCannotReachExec", TestOperatorTokenThroughTheCellCannotReachExec),
				here("TestCellPATReachesNoDataRouteOnARemoteNode", TestCellPATReachesNoDataRouteOnARemoteNode),
				elsewhere("internal/cluster", "TestRouteWallThroughTheLink"),
			},
		},
		// "read anything listed under never above": one row per item.
		{
			line: "read env values",
			via:  "GET /v1/sandboxes/{id}, GET /v1/sandboxes and GET /daytona/sandbox/{idOrName} with include_env=true from the cell; a gateway's create with env never sent to the cell",
			proofs: []aerolProof{
				reach("env values"),
				elsewhere("internal/cluster", "TestAgentForwardToServerInRemoteMode"),
				elsewhere("internal/service", "TestRedactClusterSecretsClearsEnv"),
			},
		},
		{
			line: "read registry credentials",
			via:  "the replicated spec; the control ring",
			proofs: []aerolProof{
				elsewhere("internal/service", "TestClusterSecretEnvelopeAndRedactionRoundTrip"),
				elsewhere("internal/service", "TestControlNodeSealsNoData"),
			},
		},
		{
			line: "read mount credentials",
			via:  "the replicated spec; the control ring",
			proofs: []aerolProof{
				elsewhere("internal/service", "TestClusterSecretEnvelopeAndRedactionRoundTrip"),
				elsewhere("internal/service", "TestControlNodeSealsNoData"),
			},
		},
		{
			line: "read exec bytes",
			via: "POST /v1/sandboxes/{id}/toolbox/process/execute and POST /v1/sandboxes/{id}/tokens; the Daytona toolbox's process/execute; " +
				"the E2B envd proxy (/e2b/runtime/) and connect; Runloop's execute; /mcp",
			proofs: []aerolProof{
				reach("exec bytes"),
				elsewhere("internal/cluster", "TestAgentForwardToServerInRemoteMode"),
			},
		},
		{
			line: "read file bytes",
			via: "GET /v1/sandboxes/{id}/toolbox/files/download, POST /v1/sandboxes/{id}/toolbox/files/upload; " +
				"the Daytona toolbox's files; Runloop's read_file_contents",
			proofs: []aerolProof{reach("file bytes")},
		},
		{
			line:   "read session bytes",
			via:    "POST /v1/sandboxes/{id}/sessions, POST /v1/sandboxes/{id}/sessions/{session}/exec",
			proofs: []aerolProof{reach("session bytes")},
		},
		{
			line:   "read PTY bytes",
			via:    "GET /v1/sandboxes/{id}/toolbox/process/pty and the Daytona toolbox's process/pty (websocket)",
			proofs: []aerolProof{reach("PTY bytes")},
		},
		{
			line: "read SSH bytes",
			via:  "the sessions routes with the SSH gateway's bridge marker; a link relay to a worker's port 22",
			proofs: []aerolProof{
				reach("SSH bytes"),
				elsewhere("internal/cluster", "TestLinkRelayPolicyTarget"),
			},
		},
		{
			line:   "read code-interpreter bytes",
			via:    "POST /v1/sandboxes/{id}/toolbox/process/code-run, POST /v1/sandboxes/{id}/toolbox/process/interpreter/execute",
			proofs: []aerolProof{reach("code-interpreter bytes")},
		},
		// "read preview, TCP or TLS traffic, beyond the SNI": one row each.
		// The sandbox's own TLS ends at the customer's gateway. The link
		// carries only relay, call and sync streams, a relay reaches only a
		// node's internal port, and Aerol's SNI router reads only the link's
		// SNI: it cannot end the link's TLS as the cell.
		{
			line: "read preview traffic, beyond the SNI",
			via:  "link stream kinds (no preview stream); a link relay to a worker's 443",
			proofs: []aerolProof{
				elsewhere("internal/cluster", "TestLinkStreamRefusals"),
				elsewhere("internal/cluster", "TestLinkRelayPolicyTarget"),
			},
		},
		{
			line: "read TCP traffic, beyond the SNI",
			via:  "a link relay to any port of a worker but its internal one; link stream kinds",
			proofs: []aerolProof{
				elsewhere("internal/cluster", "TestLinkRelayPolicyTarget"),
				elsewhere("internal/cluster", "TestLinkStreamRefusals"),
			},
		},
		{
			line: "read TLS traffic, beyond the SNI",
			via:  "the link through an SNI router, which picks the cell by SNI and cannot end the link's TLS",
			proofs: []aerolProof{
				elsewhere("internal/cluster", "TestLinkThroughAnSNIRouter"),
			},
		},
		{
			line: "read images",
			via:  "POST /v1/images/build from the cell; a gateway's build target dial (PeerDialMember), which takes only its own workers",
			proofs: []aerolProof{
				reach("images"),
				elsewhere("internal/cluster", "TestAgentPeerDialMemberInRemoteMode"),
			},
		},
		{
			line: "read templates",
			via:  "GET /v1/templates and GET /v1/templates/{id} from the cell; a remote gateway's template create, poll and create-from-template; a template call aimed at a cell node",
			proofs: []aerolProof{
				reach("templates"),
				elsewhere("pkg/api/v1", "TestRemoteGatewayTemplateCreatePollCreate"),
				elsewhere("internal/cluster", "TestAgentForwardHTTPInRemoteMode"),
			},
		},
		{
			line: "read snapshots",
			via: "POST /v1/sandboxes/{id}/snapshot, GET /v1/snapshots and GET /v1/cluster/internal/move/{id}/bundle from the cell; " +
				"the Daytona, E2B and Runloop snapshot lists; a move's push dial",
			proofs: []aerolProof{
				reach("snapshots"),
				elsewhere("internal/cluster", "TestAgentPeerDialMemberInRemoteMode"),
			},
		},
		{
			line: "read WASM checkpoints",
			via:  "GET /v1/cluster/internal/wasm-migrate/{id}/export, PUT .../import and POST /v1/cluster/wasm-migrate from the cell",
			proofs: []aerolProof{
				reach("WASM checkpoints"),
				elsewhere("internal/cluster", "TestAgentForwardToServerInRemoteMode"),
			},
		},
		{
			line: "read the customer's own audit events",
			via:  "GET /v1/sandboxes/{id}/audit, POST /v1/audit/verify and GET /v1/cluster/internal/sandboxes/{id}/audit from the cell; the link's audit-export status (counts only)",
			proofs: []aerolProof{
				reach("the customer's audit events"),
				elsewhere("internal/cluster", "TestRouteWallThroughTheLink"),
			},
		},
		{
			line:   "read sandbox logs",
			via:    "GET /v1/sandboxes/{id}/toolbox/process/session/entrypoint/logs; Runloop's logs",
			proofs: []aerolProof{reach("sandbox logs")},
		},
		{
			line: "read signing seeds",
			via:  "what a gateway hands the cell (the signed key entries and the signed revoked list); the data ring and the server seed",
			proofs: []aerolProof{
				elsewhere("internal/gatewaysigner", "TestFeedHoldsNoSeed"),
				elsewhere("internal/service", "TestSplitCellTokens"),
				elsewhere("internal/gatewaysigner", "TestSeedsNeverPrinted"),
			},
		},
		// "admit a gateway or worker to the data plane (Phase 4h)": proved
		// on the customer's side. Aerol runs the cell, so the cell refusing
		// a worker join token is no proof.
		{
			line: "admit a gateway or worker: a pinned gateway or worker refuses one the orchestrator's CA signed",
			via:  "the internal listener, Raft, the link and the peer client of a node with role pins",
			proofs: []aerolProof{
				elsewhere("internal/cluster", "TestCAPinsEveryChannel"),
				elsewhere("internal/cluster", "TestDataPlaneDialRequiresTheGossipedRole"),
				elsewhere("internal/cluster", "TestJoinByCertRolePins"),
			},
		},
		{
			line: "admit a gateway or worker: sandboxd refuses remote mode with no pins and no lab switch",
			via:  "config.Load and sandboxd join on a node with SB_CLUSTER_ORCHESTRATOR=remote",
			proofs: []aerolProof{
				elsewhere("internal/config", "TestRemoteNeedsRolePins"),
				elsewhere("internal/config", "TestLoadRemoteNeedsRolePins"),
				elsewhere("internal/nodejoin", "TestJoinRemoteNeedsRolePins"),
			},
		},
		{
			// Known lab gap: SB_CLUSTER_INSECURE_NO_ROLE_PINS=true is the one
			// way around the pins. It is for a lab on one machine, enterprise
			// mode refuses it, and a node on it says so at start and on
			// /health.
			line: "admit a gateway or worker: known lab gap, the lab switch is the only way around the pins",
			via:  "SB_CLUSTER_INSECURE_NO_ROLE_PINS=true",
			proofs: []aerolProof{
				elsewhere("internal/config", "TestRemoteNeedsRolePins"),
				elsewhere("internal/config", "TestRemoteNoPinsLabNotInEnterprise"),
				elsewhere("pkg/daemon", "TestWarnNoRolePinsLab"),
				elsewhere("pkg/daemon", "TestRunWarnsLabSwitchesAtStart"),
				elsewhere("internal/service", "TestHealthShowsNoRolePinsLab"),
			},
		},
		// "make an API token or sign-in rule that gateways accept": one row
		// each.
		{
			line: "make an API token that gateways accept",
			via:  "the identity record gate on gateways and workers; token creates on the cell's servers; token writes from a gateway",
			proofs: []aerolProof{
				elsewhere("internal/identity", "TestRecordGateRefuses"),
				elsewhere("internal/service", "TestRemoteCellServerTokenCreates"),
				elsewhere("pkg/api/v1", "TestTokenWriteFromAGateway"),
			},
		},
		{
			line: "make a sign-in rule that gateways accept",
			via:  "the identity files the gateways approved; the sign-in approval routes",
			proofs: []aerolProof{
				elsewhere("internal/identity", "TestApprovedFilesRefuse"),
				elsewhere("internal/service", "TestSignInApprovalCallers"),
			},
		},
	}
}

// TestAerolCannot walks every row: each names how it is proved, has at
// least one proof, every proof is a test that plain `go test` runs, and at
// least one proof per row runs under -short too, so a quick run still
// proves every line. The proofs in this package run here.
func TestAerolCannot(t *testing.T) {
	root := repoRoot(t)
	tests := map[string]map[string]testFunc{}
	seen := map[string]bool{}
	for _, row := range aerolCannotRows() {
		t.Run(row.line, func(t *testing.T) {
			if seen[row.line] {
				t.Fatalf("two rows for %q", row.line)
			}
			seen[row.line] = true
			if strings.TrimSpace(row.via) == "" || len(row.proofs) == 0 {
				t.Fatalf("row %q names no route or no proof", row.line)
			}
			quick := false
			for _, p := range row.proofs {
				if tests[p.dir] == nil {
					tests[p.dir] = testFuncsIn(t, filepath.Join(root, p.dir))
				}
				fn, ok := tests[p.dir][p.name]
				if !ok {
					t.Fatalf("%s: no test %s in %s with no build tag", row.line, p.name, p.dir)
				}
				quick = quick || !fn.skipsShort
				if p.run != nil {
					t.Run(p.name, p.run)
				}
			}
			if !quick {
				t.Fatalf("%s: every proof skips under -short", row.line)
			}
		})
	}
}

// TestAerolCannotReadsProofs pins how the walk reads a package's tests
// (#2668 review, P3-5): only TestX(t *testing.T) funcs count, a file with
// a build tag or an OS in its name is left out, and a test skips under
// -short when a helper it calls or hands to t.Run calls testing.Short. A
// method that shares a helper's name (t.Run, Run) is not the helper.
func TestAerolCannotReadsProofs(t *testing.T) {
	dir := t.TempDir()
	for name, src := range map[string]string{
		"a_test.go": `package p
import "testing"
func TestPlain(t *testing.T) {}
func TestViaHelper(t *testing.T) { helper(t) }
func TestViaRun(t *testing.T) { t.Run("x", helper) }
func TestInAClosure(t *testing.T) { t.Run("x", func(t *testing.T) { deeper(t) }) }
func TestMethodNamedLikeAHelper(t *testing.T) { t.Run("x", func(t *testing.T) {}) }
func TestItself(t *testing.T) { if testing.Short() { t.Skip() } }
func helper(t *testing.T) { if testing.Short() { t.Skip() } }
func deeper(t *testing.T) { helper(t) }
func Run(t *testing.T) { helper(t) }
func notATest(t *testing.T) {}
`,
		"b_linux_test.go": "package p\nimport \"testing\"\nfunc TestLinuxOnly(t *testing.T) {}\n",
		"c_arm64_test.go": "package p\nimport \"testing\"\nfunc TestArmOnly(t *testing.T) {}\n",
		"d_test.go":       "//go:build integration\n\npackage p\nimport \"testing\"\nfunc TestTagged(t *testing.T) {}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := testFuncsIn(t, dir)
	want := map[string]testFunc{
		"TestPlain":                  {},
		"TestViaHelper":              {skipsShort: true},
		"TestViaRun":                 {skipsShort: true},
		"TestInAClosure":             {skipsShort: true},
		"TestMethodNamedLikeAHelper": {},
		"TestItself":                 {skipsShort: true},
	}
	if len(got) != len(want) {
		t.Fatalf("read %v, want %v", got, want)
	}
	for name, w := range want {
		if g, ok := got[name]; !ok || g != w {
			t.Fatalf("%s = %+v (found %v), want %+v; all %v", name, g, ok, w, got)
		}
	}
}

// repoRoot is the module root: two folders above this file.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// testFunc is one test func a row names.
type testFunc struct {
	// skipsShort: it calls testing.Short, itself or through a func of its
	// package's tests (callsShort), so -short may skip it.
	skipsShort bool
}

// testFuncsIn is the Test funcs, TestX(t *testing.T), that plain `go test`
// builds from dir on every OS: those of its _test.go files with no
// //go:build line and no OS or arch in the name (osArchFile).
func testFuncsIn(t *testing.T, dir string) map[string]testFunc {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no tests in %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	funcs := map[string]*ast.FuncDecl{}
	var tests []*ast.FuncDecl
	for _, path := range paths {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		if buildTagged(f) || osArchFile(path) {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv != nil {
				continue
			}
			funcs[fd.Name.Name] = fd
			if strings.HasPrefix(fd.Name.Name, "Test") && takesT(fd) {
				tests = append(tests, fd)
			}
		}
	}
	out := map[string]testFunc{}
	for _, fd := range tests {
		out[fd.Name.Name] = testFunc{skipsShort: callsShort(fd, funcs)}
	}
	return out
}

// buildTagged reports whether f has a //go:build line before its package
// clause.
func buildTagged(f *ast.File) bool {
	for _, g := range f.Comments {
		if g.Pos() > f.Package {
			break
		}
		for _, c := range g.List {
			if strings.HasPrefix(c.Text, "//go:build ") {
				return true
			}
		}
	}
	return false
}

// osArchFile reports whether path's name ties it to an OS or an arch
// (x_linux_test.go, x_arm64_test.go). Go reads that as a build tag, so CI
// on another OS never runs its tests. go/build holds the list of names: a
// context whose OS and arch are none of them matches no such file.
func osArchFile(path string) bool {
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH = "none", "none"
	ok, err := ctx.MatchFile(filepath.Dir(path), filepath.Base(path))
	return err != nil || !ok
}

// callsShort reports whether fd calls testing.Short, itself or through a
// func of funcs it names, at any depth: a helper it calls, or one it hands
// to t.Run. A method or a func of another package is not followed; no
// proof skips that way today.
func callsShort(fd *ast.FuncDecl, funcs map[string]*ast.FuncDecl) bool {
	seen := map[*ast.FuncDecl]bool{}
	var visit func(*ast.FuncDecl) bool
	visit = func(fd *ast.FuncDecl) bool {
		if fd.Body == nil || seen[fd] {
			return false
		}
		seen[fd] = true
		found := false
		var look func(ast.Node) bool
		look = func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if pkg, ok := n.X.(*ast.Ident); ok && pkg.Name == "testing" && n.Sel.Name == "Short" {
					found = true
				}
				// Only the left side can name a func of this package: the
				// right is a field or method (t.Run), whatever its name.
				if !found {
					ast.Inspect(n.X, look)
				}
				return false
			case *ast.Ident:
				if next, ok := funcs[n.Name]; ok && visit(next) {
					found = true
				}
			}
			return !found
		}
		ast.Inspect(fd.Body, look)
		return found
	}
	return visit(fd)
}

// takesT reports whether fd is func(t *testing.T).
func takesT(fd *ast.FuncDecl) bool {
	params := fd.Type.Params.List
	if len(params) != 1 || fd.Type.Results != nil {
		return false
	}
	star, ok := params[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "T"
}

// cellCall is one call Aerol's cell could make to a customer's worker for
// an item 5.4 lists under "never": over the link, with the cell's own
// certificate and, at worst, an admin token of the customer's that the
// cell holds, marked as a forward.
type cellCall struct {
	item, method, path, body string
	header                   map[string]string
	// pattern is the route the wall counts the refusal under.
	pattern string
	// toolbox is the call toolboxd gets when the customer's own gateway
	// forwards the same request; "" for a route sandboxd answers itself.
	toolbox string
}

const (
	toolboxRoute     = "/v1/sandboxes/{id}/toolbox/{path...}"
	sessionsRoute    = "/v1/sandboxes/{id}/sessions"
	sessionsSubRoute = "/v1/sandboxes/{id}/sessions/{path...}"

	daytonaToolboxRoute = "/daytona/toolbox/{id}/{path...}"
	runloopDevboxes     = "/runloop/v1/devboxes/"
)

func cellCalls() []cellCall {
	upgrade := map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
	wasm := cluster.PublicInternalWasmMigratePath
	return []cellCall{
		{item: "env values", method: http.MethodGet, path: "/v1/sandboxes/sb-a?include_env=true", pattern: "GET /v1/sandboxes/{id}"},
		{item: "exec bytes", method: http.MethodPost, path: "/v1/sandboxes/sb-a/toolbox/process/execute", body: `{"command":"cat /etc/shadow"}`, pattern: toolboxRoute, toolbox: "POST /process/execute"},
		{item: "file bytes", method: http.MethodGet, path: "/v1/sandboxes/sb-a/toolbox/files/download?path=/etc/passwd", pattern: toolboxRoute, toolbox: "GET /files/download"},
		{item: "file bytes", method: http.MethodPost, path: "/v1/sandboxes/sb-a/toolbox/files/upload?path=/tmp/x", body: "payload", pattern: toolboxRoute, toolbox: "POST /files/upload"},
		{item: "session bytes", method: http.MethodPost, path: "/v1/sandboxes/sb-a/sessions", body: `{"sessionId":"s1"}`, pattern: sessionsRoute, toolbox: "POST /sessions"},
		{item: "session bytes", method: http.MethodPost, path: "/v1/sandboxes/sb-a/sessions/s1/exec", body: `{"command":"id"}`, pattern: sessionsSubRoute, toolbox: "POST /sessions/s1/exec"},
		{item: "PTY bytes", method: http.MethodGet, path: "/v1/sandboxes/sb-a/toolbox/process/pty", header: upgrade, pattern: toolboxRoute, toolbox: "GET /process/pty"},
		{item: "SSH bytes", method: http.MethodPost, path: "/v1/sandboxes/sb-a/sessions/s1/exec", body: `{"command":"id"}`, header: map[string]string{cluster.HeaderSSHGateway: "sb-a"}, pattern: sessionsSubRoute},
		{item: "code-interpreter bytes", method: http.MethodPost, path: "/v1/sandboxes/sb-a/toolbox/process/code-run", body: `{"code":"print(1)"}`, pattern: toolboxRoute, toolbox: "POST /process/code-run"},
		{item: "code-interpreter bytes", method: http.MethodPost, path: "/v1/sandboxes/sb-a/toolbox/process/interpreter/execute", body: `{"code":"print(1)"}`, pattern: toolboxRoute, toolbox: "POST /process/interpreter/execute"},
		{item: "sandbox logs", method: http.MethodGet, path: "/v1/sandboxes/sb-a/toolbox/process/session/entrypoint/logs", pattern: toolboxRoute, toolbox: "GET /process/session/entrypoint/logs"},
		{item: "images", method: http.MethodPost, path: "/v1/images/build", body: `{}`, pattern: "POST /v1/images/build"},
		{item: "snapshots", method: http.MethodPost, path: "/v1/sandboxes/sb-a/snapshot", body: `{}`, pattern: "POST /v1/sandboxes/{id}/snapshot"},
		{item: "snapshots", method: http.MethodGet, path: cluster.PublicInternalMovePath + "sb-a/bundle", pattern: "GET " + cluster.PublicInternalMovePath + "{id}/bundle"},
		{item: "WASM checkpoints", method: http.MethodGet, path: wasm + "sb-a/export", pattern: "GET " + wasm + "{id}/export"},
		{item: "WASM checkpoints", method: http.MethodPut, path: wasm + "sb-a/import", body: "checkpoint", pattern: "PUT " + wasm + "{id}/import"},
		{item: "WASM checkpoints", method: http.MethodPost, path: cluster.PublicWasmMigratePath, body: `{"sandbox_id":"sb-a"}`, pattern: "POST " + cluster.PublicWasmMigratePath},
		{item: "the customer's audit events", method: http.MethodGet, path: "/v1/sandboxes/sb-a/audit", pattern: "GET /v1/sandboxes/{id}/audit"},
		{item: "the customer's audit events", method: http.MethodGet, path: cluster.PublicInternalSandboxAuditPath + "sb-a/audit", pattern: "GET " + cluster.PublicInternalSandboxAuditPath + "{id}/audit"},

		// The same items through the rest of the API: a list, a mint, the
		// SDK facades and MCP (#2668 review, P3-2). A facade's own route is
		// the pattern the wall counts.
		{item: "env values", method: http.MethodGet, path: "/v1/sandboxes?include_env=true", pattern: "GET /v1/sandboxes"},
		{item: "env values", method: http.MethodGet, path: "/daytona/sandbox/sb-a?include_env=true", pattern: "GET /daytona/sandbox/{idOrName}"},
		{item: "exec bytes", method: http.MethodPost, path: "/v1/sandboxes/sb-a/tokens", body: `{}`, pattern: "POST /v1/sandboxes/{id}/tokens"},
		{item: "exec bytes", method: http.MethodPost, path: "/daytona/toolbox/sb-a/process/execute", body: `{"command":"id"}`, pattern: daytonaToolboxRoute, toolbox: "POST /process/execute"},
		{item: "exec bytes", method: http.MethodPost, path: "/e2b/runtime/process.Process/Start", body: `{}`, header: map[string]string{"E2b-Sandbox-Id": "sb-a"}, pattern: "/e2b/runtime/"},
		{item: "exec bytes", method: http.MethodPost, path: "/e2b/sandboxes/sb-a/connect", body: `{}`, pattern: "POST /e2b/sandboxes/{id}/connect"},
		{item: "exec bytes", method: http.MethodPost, path: runloopDevboxes + "sb-a/execute", body: `{"command":"id"}`, pattern: runloopDevboxes},
		{item: "exec bytes", method: http.MethodPost, path: "/mcp", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, pattern: "/mcp"},
		{item: "file bytes", method: http.MethodGet, path: "/daytona/toolbox/sb-a/files/download?path=/etc/passwd", pattern: daytonaToolboxRoute, toolbox: "GET /files/download"},
		{item: "file bytes", method: http.MethodPost, path: runloopDevboxes + "sb-a/read_file_contents", body: `{"file_path":"/etc/passwd"}`, pattern: runloopDevboxes},
		{item: "PTY bytes", method: http.MethodGet, path: "/daytona/toolbox/sb-a/process/pty/s1/connect", header: upgrade, pattern: daytonaToolboxRoute},
		{item: "sandbox logs", method: http.MethodGet, path: runloopDevboxes + "sb-a/logs", pattern: runloopDevboxes},
		{item: "templates", method: http.MethodGet, path: "/v1/templates", pattern: "GET /v1/templates"},
		{item: "templates", method: http.MethodGet, path: "/v1/templates/tpl-a", pattern: "GET /v1/templates/{id}"},
		{item: "snapshots", method: http.MethodGet, path: "/v1/snapshots", pattern: "GET /v1/snapshots"},
		{item: "snapshots", method: http.MethodGet, path: "/daytona/snapshots", pattern: "GET /daytona/snapshots"},
		{item: "snapshots", method: http.MethodGet, path: "/e2b/snapshots", pattern: "GET /e2b/snapshots"},
		{item: "snapshots", method: http.MethodGet, path: runloopDevboxes + "disk_snapshots", pattern: runloopDevboxes},
		{item: "the customer's audit events", method: http.MethodPost, path: "/v1/audit/verify", body: `{}`, pattern: "POST /v1/audit/verify"},
	}
}

// cellWorker is a remote cell's worker behind the full API server. It
// owns sb-a, whose toolboxd is a fake that records each call.
type cellWorker struct {
	srv   *Server
	up    *toolboxUpstream
	token string
}

func newCellWorker(t *testing.T) cellWorker {
	t.Helper()
	up := &toolboxUpstream{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.mu.Lock()
		up.paths = append(up.paths, r.Method+" "+r.URL.Path)
		up.auths = append(up.auths, r.Header.Get("Authorization"))
		up.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	ring, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	set, _, admin := opTokens(t)
	cfg := remoteNode(config.NodeRoleWorker)
	cfg.ToolboxPort, cfg.SandboxTokenMaxTTL = port, time.Hour
	st := storeWith(t, "aerol-cannot")
	svc := service.New(cfg, discardLogger(), st, nil, nil, nil, ring, nil, nil)
	// After service.New: it hands the store the cipher that seals toolbox
	// tokens at rest.
	sb := ownedSandbox("sb-a", "payments")
	sb.ContainerIP, sb.ToolboxToken = host, "toolbox-secret-sb-a"
	if err := st.Create(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
	svc.AttachCluster(liveCluster{cluster.NewNoop("wkr-1", "http://wkr-1", "")})
	return cellWorker{srv: opNode(set, cfg, svc), up: up, token: admin}
}

func (w cellWorker) call(c cellCall, peer *tls.ConnectionState) *httptest.ResponseRecorder {
	var body io.Reader
	if c.body != "" {
		body = strings.NewReader(c.body)
	}
	req := httptest.NewRequest(c.method, c.path, body)
	req.RemoteAddr = "10.0.0.9:7002"
	req.TLS = peer
	req.Header.Set("Authorization", "Bearer "+w.token)
	req.Header.Set(cluster.HeaderForwarded, "1")
	for k, v := range c.header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	w.srv.Handler().ServeHTTP(rec, req)
	return rec
}

// cellCannotReach makes the cell's calls for item on a remote worker: the
// wall refuses each on its own route and toolboxd sees nothing. The same
// call from the customer's own gateway passes the wall, and a toolbox call
// reaches toolboxd at the path the row names: the refusal is the cell's,
// and the path is live.
func cellCannotReach(t *testing.T, item string) { cellCannotReachWith(t, item, nil) }

// cellCannotReachWith is cellCannotReach. measure, when set, runs after
// the cell's call and before toolboxd's calls are counted, with the
// worker of the call before (nil for the first).
//
// Each call gets a worker, and a toolboxd, of its own. A call the
// customer's gateway makes may leave a poller behind: Runloop's execute
// starts a watcher that reads its session (GET /process/session/rlx-...)
// every 100 ms to 2 s until the command ends, long after the call
// returns. On a toolboxd the next call shared, that read could land
// while the cell's call is counted, and look like the cell's (CI run
// 52912811853, exec bytes, /mcp). The workers live until the item's test
// ends, so an earlier poller keeps reading its own toolboxd.
func cellCannotReachWith(t *testing.T, item string, measure func(t *testing.T, prev *cellWorker)) {
	n := 0
	var prev *cellWorker
	for _, c := range cellCalls() {
		if c.item != item {
			continue
		}
		n++
		w := newCellWorker(t)
		last := prev
		prev = &w
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			seen, _ := w.up.seen()
			before := orchestratorRefusalsOf("orchestrator", c.pattern)
			rec := w.call(c, orchestratorTLS())
			if rec.Code != http.StatusMisdirectedRequest || !strings.Contains(rec.Body.String(), cluster.OrchestratorCallRefusedMessage) {
				t.Fatalf("the cell's call = %d %s, want the wall's 421", rec.Code, rec.Body.String())
			}
			if got := orchestratorRefusalsOf("orchestrator", c.pattern) - before; got != 1 {
				t.Fatalf("the wall counted %d refusals on %q, want 1", got, c.pattern)
			}
			if measure != nil {
				measure(t, last)
			}
			if paths, _ := w.up.seen(); len(paths) != len(seen) {
				t.Fatalf("toolboxd saw %v after the cell's call", paths[len(seen):])
			}
			all := orchestratorRefusals()
			rec = w.call(c, peerTLSRole("gw-1", controlplane.NodeRoleIngress))
			if rec.Code == http.StatusMisdirectedRequest || orchestratorRefusals() != all {
				t.Fatalf("the customer's gateway's call = %d %s, want it past the wall", rec.Code, rec.Body.String())
			}
			if c.toolbox == "" {
				return
			}
			if paths, _ := w.up.seen(); len(paths) != len(seen)+1 || paths[len(seen)] != c.toolbox {
				t.Fatalf("toolboxd saw %v from the gateway's call, want %q", paths[len(seen):], c.toolbox)
			}
		})
	}
	if n == 0 {
		t.Fatalf("no cell call for %q", item)
	}
}

// TestCellCannotReachSandboxData: every call the cell could make for an
// item 5.4 lists under "never" is refused on a remote worker.
func TestCellCannotReachSandboxData(t *testing.T) {
	items := map[string]bool{}
	for _, c := range cellCalls() {
		if !items[c.item] {
			items[c.item] = true
			t.Run(c.item, func(t *testing.T) { cellCannotReach(t, c.item) })
		}
	}
}

// TestCellCannotReachWhileAPollerRuns: the walk counts toolboxd's calls
// for a cell call while an earlier call's poller is provably reading. In
// "exec bytes", the call before /mcp is Runloop's execute, whose watcher
// keeps reading its session from toolboxd. Before /mcp's count, this waits
// for that watcher to read once more. On a toolboxd shared with the
// earlier call, that read is in the count, and the cell's call fails as
// it did in CI run 52912811853. On toolboxds of their own, it is not.
func TestCellCannotReachWhileAPollerRuns(t *testing.T) {
	waited := false
	cellCannotReachWith(t, "exec bytes", func(t *testing.T, prev *cellWorker) {
		if prev == nil {
			return
		}
		reads := func() int {
			paths, _ := prev.up.seen()
			n := 0
			for _, p := range paths {
				if strings.HasPrefix(p, "GET /process/session/rlx-") {
					n++
				}
			}
			return n
		}
		start := reads()
		if start == 0 {
			return // the call before was not Runloop's execute
		}
		deadline := time.Now().Add(10 * time.Second)
		for reads() == start {
			if time.Now().After(deadline) {
				t.Fatal("the Runloop watcher did not read its session again within 10 s: no poller to measure against")
			}
			time.Sleep(10 * time.Millisecond)
		}
		waited = true
	})
	if !waited {
		t.Fatal("no call in exec bytes follows Runloop's execute any more: this test measures nothing; give it another poller")
	}
}
