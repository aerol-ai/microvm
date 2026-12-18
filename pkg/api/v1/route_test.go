package v1

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

func fleetToken(role controlplane.Role) controlplane.Access {
	return controlplane.Access{Fleet: true, Role: role, Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_" + string(role)}}
}

// The v1 403 for the PAT on a cluster-internal route keeps the pre-T2
// mTLS text when the request has no peer certificate. A PAT request that
// does carry one but was forwarded is an operator, not a node, and is told
// so; everyone else gets apihttp.WriteForbidden's body.
func TestV1WriteForbidden(t *testing.T) {
	internal := func(access controlplane.Access) apihttp.Denial {
		return apihttp.Denial{Permission: controlplane.PermClusterInternal, Access: access}
	}
	plain := httptest.NewRequest(http.MethodPost, cluster.PublicInternalApplyPath, nil)
	withCert := httptest.NewRequest(http.MethodPost, cluster.PublicInternalApplyPath, nil)
	addVerifiedClientCertificate(withCert, &x509.Certificate{DNSNames: []string{"node:peer-test"}})
	cases := []struct {
		name string
		req  *http.Request
		d    apihttp.Denial
		want string
	}{
		{"PAT without a peer certificate", plain, internal(controlplane.OperatorAccess()), "cluster internal endpoint requires mTLS\n"},
		{"PAT forwarded by a peer", withCert, internal(controlplane.OperatorAccess()), `{"error":"cluster internal endpoints serve cluster nodes only"}` + "\n"},
		{"token admin", plain, internal(fleetToken(controlplane.RoleAdmin)),
			`{"error":"role admin on all teams cannot cluster.internal; it is reserved for cluster nodes and no role grants it","required_permission":"cluster.internal","role":"admin"}` + "\n"},
		{"fleet route", plain, apihttp.Denial{Permission: controlplane.PermFleetAdmin, Access: controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acct"}}},
			`{"error":"operator authorization required"}` + "\n"},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		writeForbidden(rec, tc.req, tc.d)
		if rec.Code != http.StatusForbidden || rec.Body.String() != tc.want {
			t.Errorf("%s: %d %q, want %q", tc.name, rec.Code, rec.Body.String(), tc.want)
		}
	}
}

// patternMux is the real mux, and the list of what was mounted on it, so a
// test can walk the route table instead of a list of its own.
type patternMux struct {
	*http.ServeMux
	patterns []string
}

func (m *patternMux) Handle(pattern string, h http.Handler) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.Handle(pattern, h)
}

// Only the node: principal reaches a cluster-internal handler: a fleet
// admin token over the same peer certificate is refused before
// withInternalMTLS runs, and the node then still needs a verified peer
// certificate and live membership. Every route under the internal prefix
// is checked, read from the route table, so a route added later is too.
// The refusals happen before the handler, so they are checked for every
// method; "reaches the handler" is checked for the GET routes, whose
// handlers need no body.
func TestClusterInternalNeedsTheNodePrincipal(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := storepkg.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := service.New(config.Config{}, logger, st, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(&secretInternalTestCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")})
	var caller controlplane.Access
	mux := &patternMux{ServeMux: http.NewServeMux()}
	RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(controlplane.ContextWithAccess(r.Context(), caller)))
		})
	}})
	const internalPrefix = PathPrefix + "/cluster/internal/"
	// Handlers that answer this empty request 403 themselves, once the
	// node got through: their own text shows the handler ran.
	handlerRefusals := map[string]string{
		"GET " + cluster.PublicInternalMovePath + "{id}/bundle":        "no snapshot move of this sandbox names this node",
		"GET " + cluster.PublicInternalWasmMigratePath + "{id}/export": "a WASM migration export goes only to a server",
		"GET " + cluster.PublicInternalAuditExportPath:                 "only a server reads a node's audit export status",
		"GET " + cluster.PublicInternalUpgradePreparePath:              "only a server runs a node's upgrade pre-step",
	}
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	var gets []string
	checked := 0
	for _, pattern := range mux.patterns {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok || !strings.HasPrefix(path, internalPrefix) {
			continue
		}
		checked++
		target := wildcard.ReplaceAllString(path, "x")
		if method == http.MethodGet {
			gets = append(gets, path)
		}
		for name, tc := range map[string]struct {
			access controlplane.Access
			peer   string
			want   int
		}{
			"admin token over mTLS":      {fleetToken(controlplane.RoleAdmin), "peer-test", http.StatusForbidden},
			"operator over mTLS":         {controlplane.OperatorAccess(), "peer-test", http.StatusForbidden},
			"live node without its cert": {controlplane.NodeAccess("peer-test", controlplane.NodeRoleServer), "", http.StatusForbidden},
			"node not a member":          {controlplane.NodeAccess("ghost", controlplane.NodeRoleServer), "ghost", http.StatusForbidden},
			"live node":                  {controlplane.NodeAccess("peer-test", controlplane.NodeRoleServer), "peer-test", http.StatusOK},
		} {
			if tc.want == http.StatusOK && method != http.MethodGet {
				continue
			}
			caller = tc.access
			req := httptest.NewRequest(method, target, nil)
			if tc.peer != "" {
				addVerifiedClientCertificate(req, &x509.Certificate{DNSNames: []string{"node:" + tc.peer}})
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if tc.want == http.StatusOK {
				own, ok := handlerRefusals[pattern]
				if rec.Code == http.StatusForbidden && (!ok || !strings.Contains(rec.Body.String(), own)) {
					t.Errorf("%s %s: refused %q; a live node must reach the handler", name, pattern, rec.Body.String())
				}
				continue
			}
			if rec.Code != tc.want {
				t.Errorf("%s %s: %d %q, want %d", name, pattern, rec.Code, rec.Body.String(), tc.want)
			}
		}
	}
	// The walk found the table: the routes this PR and earlier ones added
	// are in it.
	for _, path := range []string{cluster.PublicInternalDrainedNodesPath, cluster.PublicInternalActiveVersionPath, cluster.PublicInternalDeniedNodesPath} {
		if !slices.Contains(gets, path) {
			t.Errorf("GET %s is not among the internal routes checked (%d checked)", path, checked)
		}
	}
}

// Capacity hides template and module inventories from anyone without
// fleet.admin: fleet scope alone (a viewer or auditor bound to every team)
// is not enough. The privilege mode (plan §11) is hidden the same way, but
// every node keeps it: a worker or gateway, with no fleet-admin role, pulls
// its peers' capacity for its own leases, and `aerolvm get nodes` would show
// "-" for every node whose lease came through one. The creates the node
// admitted lately (sandbox IDs of every tenant there) go only to fleet
// admins, a server node included: only servers count a node's load.
func TestCapacityRedactsInventoriesWithoutFleetAdmin(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := storepkg.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	admitter := capacity.New(capacity.HostInfo{CPUCores: 2, MemoryTotalMB: 2048, PrivilegeMode: "split"}, capacity.Limits{}, nil)
	svc := service.New(config.Config{}, logger, st, nil, nil, nil, nil, nil, admitter)
	svc.AttachCluster(cluster.NewNoop("n1", "http://n1", ""))
	if err := st.CreateTemplate(context.Background(), &models.Template{
		ID: "tpl-internal-app", Image: "docker://internal", Status: models.TemplateStatusReady,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := admitter.Admit("sb-other-tenant", capacity.Request{CPU: 0.5, MemoryMB: 128}); err != nil {
		t.Fatal(err)
	}
	h := &handlers{deps: Deps{Service: svc, Logger: logger}}
	for name, tc := range map[string]struct {
		access    controlplane.Access
		redacts   bool
		mode      bool // privilege_mode shown
		admitting bool // admitting shown
	}{
		"tenant":       {controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acme"}}, true, false, false},
		"fleet viewer": {fleetToken(controlplane.RoleViewer), true, false, false},
		"auditor":      {fleetToken(controlplane.RoleAuditor), true, false, false},
		"admin":        {fleetToken(controlplane.RoleAdmin), false, true, true},
		"operator":     {controlplane.OperatorAccess(), false, true, true},
		"server node":  {controlplane.NodeAccess("n2", controlplane.NodeRoleServer), false, true, true},
		"worker node":  {controlplane.NodeAccess("w1", controlplane.NodeRoleWorker), true, true, false},
		"gateway node": {controlplane.NodeAccess("g1", controlplane.NodeRoleIngress), true, true, false},
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/capacity", nil)
		req = req.WithContext(controlplane.ContextWithAccess(req.Context(), tc.access))
		rec := httptest.NewRecorder()
		h.capacity(rec, req)
		var body map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if _, exposed := body["local_template_catalog_ids"]; exposed == tc.redacts {
			t.Errorf("%s: template catalogue exposed=%v, want %v", name, exposed, !tc.redacts)
		}
		if got := string(body["privilege_mode"]); (got == `"split"`) != tc.mode {
			t.Errorf("%s: privilege_mode = %s, want shown=%v", name, got, tc.mode)
		}
		if got := string(body["admitting"]); strings.Contains(got, "sb-other-tenant") != tc.admitting {
			t.Errorf("%s: admitting = %s, want shown=%v", name, got, tc.admitting)
		}
	}
	// A request with no access at all (an internal call that set none)
	// gets the tenant's view.
	rec := httptest.NewRecorder()
	h.capacity(rec, httptest.NewRequest(http.MethodGet, "/v1/capacity", nil))
	if strings.Contains(rec.Body.String(), "privilege_mode") || strings.Contains(rec.Body.String(), "sb-other-tenant") {
		t.Errorf("no access: %s", rec.Body.String())
	}
}

// A fleet-wide read-only caller gets its own audit-read bucket, never the
// operator's, so it cannot spend the operator's budget.
func TestAuditIdentityKeyForFleetPrincipals(t *testing.T) {
	key := func(a controlplane.Access) string {
		req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/x/audit", nil)
		return auditIdentityKey(req.WithContext(controlplane.ContextWithAccess(req.Context(), a)))
	}
	if got := key(controlplane.OperatorAccess()); got != auditRateLimitIdentityKey {
		t.Errorf("operator key = %q", got)
	}
	if got := key(controlplane.NodeAccess("n1", controlplane.NodeRoleServer)); got != auditRateLimitIdentityKey {
		t.Errorf("node key = %q", got)
	}
	if got := key(fleetToken(controlplane.RoleAuditor)); got != "principal:tok_auditor" {
		t.Errorf("auditor key = %q", got)
	}
}

func TestClusterOperatorAccessNeedsFleetAdmin(t *testing.T) {
	for name, tc := range map[string]struct {
		access *controlplane.Access
		want   bool
	}{
		"internal call": {nil, true},
		"operator":      {&controlplane.Access{Fleet: true}, true},
		"fleet viewer":  {ptr(fleetToken(controlplane.RoleViewer)), false},
		"admin":         {ptr(fleetToken(controlplane.RoleAdmin)), true},
	} {
		req := httptest.NewRequest(http.MethodPost, "/v1/cluster/nodes/n1/storage-retired", nil)
		if tc.access != nil {
			req = req.WithContext(controlplane.ContextWithAccess(req.Context(), *tc.access))
		}
		if got := clusterOperatorAccess(req); got != tc.want {
			t.Errorf("%s: clusterOperatorAccess = %v, want %v", name, got, tc.want)
		}
	}
}
