package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"go/ast"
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
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/kubeapi"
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
				here("TestOperatorTokenThroughTheCellCannotReachExec", TestOperatorTokenThroughTheCellCannotReachExec),
				here("TestCellPATReachesNoDataRouteOnARemoteNode", TestCellPATReachesNoDataRouteOnARemoteNode),
				elsewhere("internal/cluster", "TestRouteWallThroughTheLink"),
			},
		},
		// "read anything listed under never above": one row per item.
		{
			line: "read env values",
			via:  "GET /v1/sandboxes/{id}?include_env=true from the cell; a gateway's create with env never sent to the cell",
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
			via:  "POST /v1/sandboxes/{id}/toolbox/process/execute",
			proofs: []aerolProof{
				reach("exec bytes"),
				elsewhere("internal/cluster", "TestAgentForwardToServerInRemoteMode"),
			},
		},
		{
			line:   "read file bytes",
			via:    "GET /v1/sandboxes/{id}/toolbox/files/download, POST /v1/sandboxes/{id}/toolbox/files/upload",
			proofs: []aerolProof{reach("file bytes")},
		},
		{
			line:   "read session bytes",
			via:    "POST /v1/sandboxes/{id}/sessions, POST /v1/sandboxes/{id}/sessions/{session}/exec",
			proofs: []aerolProof{reach("session bytes")},
		},
		{
			line:   "read PTY bytes",
			via:    "GET /v1/sandboxes/{id}/toolbox/process/pty (websocket)",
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
		{
			// The sandbox's own TLS ends at the customer's gateway. The link
			// carries only relay, call and sync streams, a relay reaches only
			// a node's internal port, and Aerol's SNI router reads only the
			// link's SNI: it cannot end the link's TLS as the cell.
			line: "read preview, TCP or TLS traffic, beyond the SNI",
			via:  "link stream kinds; a link relay to a worker's 443; the link through an SNI router",
			proofs: []aerolProof{
				elsewhere("internal/cluster", "TestLinkStreamRefusals"),
				elsewhere("internal/cluster", "TestLinkRelayPolicyTarget"),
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
			via:  "a remote gateway's template create, poll and create-from-template; a template call aimed at a cell node",
			proofs: []aerolProof{
				elsewhere("pkg/api/v1", "TestRemoteGatewayTemplateCreatePollCreate"),
				elsewhere("internal/cluster", "TestAgentForwardHTTPInRemoteMode"),
			},
		},
		{
			line: "read snapshots",
			via:  "POST /v1/sandboxes/{id}/snapshot and GET /v1/cluster/internal/move/{id}/bundle from the cell; a move's push dial",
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
			via:  "GET /v1/sandboxes/{id}/audit and GET /v1/cluster/internal/sandboxes/{id}/audit from the cell; the link's audit-export status (counts only)",
			proofs: []aerolProof{
				reach("the customer's audit events"),
				elsewhere("internal/cluster", "TestRouteWallThroughTheLink"),
			},
		},
		{
			line:   "read sandbox logs",
			via:    "GET /v1/sandboxes/{id}/toolbox/process/session/entrypoint/logs",
			proofs: []aerolProof{reach("sandbox logs")},
		},
		{
			line: "read signing seeds",
			via:  "the gateway key entries a gateway publishes to the cell; the data ring and the server seed",
			proofs: []aerolProof{
				here("TestGatewayEntriesHoldNoSeed", TestGatewayEntriesHoldNoSeed),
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
		{
			line: "make an API token or sign-in rule that gateways accept",
			via:  "the identity record gate; token creates on the cell; sign-in approvals",
			proofs: []aerolProof{
				elsewhere("internal/identity", "TestRecordGateRefuses"),
				elsewhere("internal/identity", "TestApprovedFilesRefuse"),
				elsewhere("internal/service", "TestRemoteCellServerTokenCreates"),
				elsewhere("internal/service", "TestSignInApprovalCallers"),
				elsewhere("pkg/api/v1", "TestTokenWriteFromAGateway"),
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
	// skipsShort: its body calls testing.Short, so -short may skip it.
	skipsShort bool
}

// testFuncsIn is the funcs name(t *testing.T) that the _test.go files in
// dir with no build tag declare.
func testFuncsIn(t *testing.T, dir string) map[string]testFunc {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no tests in %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	out := map[string]testFunc{}
	for _, path := range paths {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		if buildTagged(f) {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if ok && fd.Recv == nil && takesT(fd) {
				out[fd.Name.Name] = testFunc{skipsShort: callsShort(fd)}
			}
		}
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

// callsShort reports whether fd's body calls testing.Short.
func callsShort(fd *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Short" {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "testing" {
					found = true
				}
			}
		}
		return !found
	})
	return found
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
func cellCannotReach(t *testing.T, item string) {
	w := newCellWorker(t)
	n := 0
	for _, c := range cellCalls() {
		if c.item != item {
			continue
		}
		n++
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

// TestGatewayEntriesHoldNoSeed: the key entries a gateway publishes to the
// cell, which the cell keeps and hands to workers, hold public keys only.
// No seed of a sandbox-token, approval or identity key is in them, in any
// form (5.4: signing seeds never go on the link).
func TestGatewayEntriesHoldNoSeed(t *testing.T) {
	ring, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	kube := httptest.NewServer(&execCellSecret{})
	t.Cleanup(kube.Close)
	sst, err := gatewaysigner.NewStore(&kubeapi.KubeClient{Host: kube.URL, Client: kube.Client()}, "aerolvm", "c-gateway-signer", ring)
	if err != nil {
		t.Fatal(err)
	}
	g, err := gatewaysigner.NewSigner(sst, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.EnableIdentity(15 * time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Sync(context.Background(), 0, true); err != nil {
		t.Fatal(err)
	}
	_, entries, err := g.Entries()
	if err != nil || len(entries) == 0 {
		t.Fatalf("entries = %d, %v", len(entries), err)
	}
	published := bytes.Join(entries, []byte{0})
	_, tokenKey, err := g.SandboxTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	_, approvalKey, err := g.ApprovalSigner()
	if err != nil {
		t.Fatal(err)
	}
	_, identityKey, err := g.IdentitySigner()
	if err != nil {
		t.Fatal(err)
	}
	secretsOf := map[string][]byte{
		"the sandbox-token seed": tokenKey.Seed(),
		"the approval seed":      approvalKey.Seed(),
		"the identity key's D":   identityKey.D.Bytes(),
		"an identity key prime":  identityKey.Primes[0].Bytes(),
	}
	for name, secret := range secretsOf {
		for _, form := range [][]byte{
			secret,
			[]byte(base64.StdEncoding.EncodeToString(secret)),
			[]byte(base64.RawURLEncoding.EncodeToString(secret)),
			[]byte(hex.EncodeToString(secret)),
		} {
			if bytes.Contains(published, form) {
				t.Fatalf("%s is in the entries the cell gets", name)
			}
		}
	}
	// The check reads the right bytes: the public keys are there.
	pub := tokenKey.Public().(ed25519.PublicKey)
	if !bytes.Contains(published, pub) && !bytes.Contains(published, []byte(base64.StdEncoding.EncodeToString(pub))) &&
		!bytes.Contains(published, []byte(base64.RawURLEncoding.EncodeToString(pub))) {
		t.Fatal("the entries hold no sandbox-token public key: the check reads the wrong bytes")
	}
}
