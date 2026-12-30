package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// What each caller of a BYOC cell may call (plans/managed-sandbox-plane.md
// Phase 5 item 3, "What the enrollment credential may call"). One row per
// registered route, on every surface. The five letters are, in order:
//
//	E  the enrollment credential (an API token with role enrollment)
//	W  a worker's certificate, no bearer
//	G  a gateway's certificate, no bearer
//	C  an admin token for team * (the strongest token), arriving over the
//	   link: the worst a customer's network could send
//	F  the fleet admin: the operator token, on the cell itself
//
// Each letter is what the route table answers that caller:
//
//	Y  allowed, whatever the request
//	-  refused, whatever the request
//	s  some requests only: a node route for a node the caller may act on
//	   (a worker or gateway: itself; the enrollment credential: a gateway
//	   or worker, never a server), a join token for a worker or gateway
//	   (the enrollment credential), or a sandbox row without its env (a
//	   node). TestEnrollmentOwnNodeRoutes and
//	   TestEnrollmentCredentialCannotMintServerJoinToken (pkg/api/v1) and
//	   TestNodeCertificateGrantedCalls say which.
//
// The route table is one wall. The join-token handler is the second: it
// refuses a server token to the enrollment credential and to every call
// that came over the link (C's "Y" on POST /v1/cluster/join-tokens is for
// worker and gateway tokens), and on a cell that takes links to every
// caller but a fleet credential (TestServerJoinTokenRefusedOverTheLink).
//
// A route added without a row here fails TestEnrollmentScopeTable, and so
// does a row whose route is gone. Adding an E grant is a security decision
// a reviewer must see: it goes in pkg/api/v1 enrollment.go's list too.
var enrollmentScopeRows = map[string]string{
	"/daytona/toolbox/{id}":                                    "---YY",
	"/daytona/toolbox/{id}/{path...}":                          "---YY",
	"/mcp":                                                     "---YY",
	"/runloop/v1/devboxes":                                     "---YY",
	"/runloop/v1/devboxes/":                                    "---YY",
	"/v1/sandboxes/{id}/sessions":                              "-ssYY",
	"/v1/sandboxes/{id}/sessions/{path...}":                    "-ssYY",
	"/v1/sandboxes/{id}/toolbox":                               "---YY",
	"/v1/sandboxes/{id}/toolbox/{path...}":                     "---YY",
	"DELETE /daytona/sandbox/{idOrName}":                       "---YY",
	"DELETE /daytona/snapshots/{id}":                           "---YY",
	"DELETE /daytona/volumes/{volumeId}":                       "---YY",
	"DELETE /e2b/sandboxes/{id}":                               "---YY",
	"DELETE /e2b/templates/{id}":                               "---YY",
	"DELETE /v1/cluster/internal/secrets/{sandboxID}":          "-YY--",
	"DELETE /v1/cluster/join-tokens/{id}":                      "---YY",
	"DELETE /v1/cluster/members/{id}":                          "-ssYY",
	"DELETE /v1/cluster/nodes/{id}":                            "s--YY",
	"DELETE /v1/cluster/nodes/{id}/storage-retired":            "---YY",
	"DELETE /v1/cluster/orphans/{id}":                          "---YY",
	"DELETE /v1/egress-profiles/{name}":                        "---YY",
	"DELETE /v1/identity/roles/{tag}":                          "---YY",
	"DELETE /v1/js-bundles/{id}":                               "---YY",
	"DELETE /v1/sandboxes/{id}":                                "---YY",
	"DELETE /v1/sandboxes/{id}/custom-domains/{hostname}":      "---YY",
	"DELETE /v1/sandboxes/{id}/ports/{port}":                   "---YY",
	"DELETE /v1/snapshots/{id}":                                "---YY",
	"DELETE /v1/teams/{team}/quota":                            "---YY",
	"DELETE /v1/templates/{id}":                                "---YY",
	"DELETE /v1/tokens/{id}":                                   "---YY",
	"DELETE /v1/warm-pools/{image...}":                         "---YY",
	"DELETE /v1/wasm-modules/{id}":                             "---YY",
	"GET /daytona/sandbox":                                     "---YY",
	"GET /daytona/sandbox/{id}/toolbox-proxy-url":              "---YY",
	"GET /daytona/sandbox/{idOrName}":                          "---YY",
	"GET /daytona/sandbox/{idOrName}/ports/{port}/preview-url": "---YY",
	"GET /daytona/sandbox/paginated":                           "---YY",
	"GET /daytona/snapshots":                                   "---YY",
	"GET /daytona/snapshots/{id}":                              "---YY",
	"GET /daytona/volumes":                                     "---YY",
	"GET /daytona/volumes/{volumeId}":                          "---YY",
	"GET /daytona/volumes/by-name/{name}":                      "---YY",
	"GET /debug/vars":                                          "---YY",
	"GET /e2b/sandboxes":                                       "---YY",
	"GET /e2b/sandboxes/{id}":                                  "---YY",
	"GET /e2b/snapshots":                                       "---YY",
	"GET /e2b/v2/sandboxes":                                    "---YY",
	"GET /v1/capacity":                                         "-YYYY",
	"GET /v1/cluster/brake":                                    "---YY",
	"GET /v1/cluster/unplaced":                                 "---YY",
	"GET /v1/cluster/denied-nodes":                             "---YY",
	"POST /v1/cluster/unplaced/keep":                           "---YY",
	"POST /v1/cluster/unplaced/delete":                         "---YY",
	"GET /v1/cluster/create-control":                           "---YY",
	"GET /v1/cluster/gateway-signer/approval-key":              "---YY",
	"GET /v1/identity/floor":                                   "---YY",
	"GET /v1/action-log/command-gates":                         "---YY",
	"GET /v1/cluster/ingress-route/{id}":                       "---YY",
	"GET /v1/cluster/internal/action-log":                      "-YY--", // the handler refuses all but a gateway
	"GET /v1/cluster/internal/active-version":                  "-YY--",
	"GET /v1/cluster/internal/audit-acl/{id}":                  "-YY--",
	"GET /v1/cluster/internal/audit-export":                    "-YY--",
	"GET /v1/cluster/internal/delete-proofs":                   "-YY--",
	"GET /v1/cluster/internal/denied-nodes":                    "-YY--",
	"GET /v1/cluster/internal/drain/{id}":                      "-YY--",
	"GET /v1/cluster/internal/drained-nodes":                   "-YY--",
	"GET /v1/cluster/internal/enrollment-node/{id}":            "-YY--",
	"GET /v1/cluster/internal/gateway-keys":                    "-YY--",
	"GET /v1/cluster/internal/node-detail/{id}":                "-YY--",
	"GET /v1/cluster/internal/move/{id}/bundle":                "-YY--",
	"GET /v1/cluster/internal/node-storage-retirements":        "-YY--",
	"GET /v1/cluster/internal/placement-by-name/{name}":        "-YY--",
	"GET /v1/cluster/internal/placement/{id}":                  "-YY--",
	"GET /v1/cluster/internal/placements":                      "-YY--",
	"GET /v1/cluster/internal/placements/changes":              "-YY--",
	"GET /v1/cluster/internal/recovery/{ref}":                  "-YY--",
	"GET /v1/cluster/internal/sandboxes/{id}/audit":            "-YY--",
	"GET /v1/cluster/internal/signin":                          "-YY--",
	"GET /v1/cluster/internal/signing-keys":                    "-YY--",
	"GET /v1/cluster/internal/snapshot-index":                  "-YY--",
	"GET /v1/cluster/internal/snapshot-node":                   "-YY--",
	"GET /v1/cluster/internal/storage-obligations":             "-YY--",
	"GET /v1/cluster/internal/tokens":                          "-YY--",
	"GET /v1/cluster/internal/tokens/page":                     "-YY--",
	"GET /v1/cluster/internal/upgrade-prepare":                 "-YY--",
	"GET /v1/cluster/internal/upgrade/fence":                   "-YY--",
	"GET /v1/cluster/internal/upgrade/files/{sha256}":          "-YY--",
	"GET /v1/cluster/internal/volume":                          "-YY--",
	"GET /v1/cluster/internal/wasm-migrate/{id}/export":        "-YY--",
	"GET /v1/cluster/join-tokens":                              "---YY",
	"GET /v1/cluster/leader":                                   "-YYYY",
	"GET /v1/cluster/members":                                  "YYYYY",
	"GET /v1/cluster/nodes/{id}":                               "sssYY",
	"GET /v1/cluster/nodes/{id}/audit-export":                  "s--YY",
	"GET /v1/cluster/nodes/{id}/upgrade-prepare":               "s--YY",
	"GET /v1/cluster/nodes/{id}/upgrade":                       "-YY--",
	"GET /v1/cluster/edge-acme-dns/next-login":                 "Y--YY", // the handler then refuses C and F (next_login_callers_test.go)
	"GET /v1/cluster/edge-acme-dns/next-login/status":          "---YY",
	"GET /v1/cluster/edge-state":                               "---YY",
	"GET /v1/cluster/link-status":                              "---YY",
	"GET /v1/cluster/placements/{id}":                          "---YY",
	"GET /v1/cluster/sandbox-index":                            "---YY",
	"GET /v1/cluster/sandboxes/{id}/secret-holders":            "---YY",
	"GET /v1/cluster/storage-retirements":                      "---YY",
	"GET /v1/cluster/upgrade":                                  "Y--YY",
	"GET /v1/cluster/sub-ca-renewal":                           "Y--YY",
	"GET /v1/cluster/upgrade/signing":                          "---YY",
	"GET /v1/confidential":                                     "---YY",
	"GET /v1/egress-profiles":                                  "---YY",
	"GET /v1/egress-profiles/{name}":                           "---YY",
	"GET /v1/identity/roles":                                   "---YY",
	// The identity-file approvals: the route table lets the customer's
	// admin through; the gateway's service then takes only the customer's
	// own sign-in or API token (TestSignInApprovalCallers).
	"GET /v1/identity/signin/proposals":                       "---YY",
	"GET /v1/identity/signin/proposals/{id}":                  "---YY",
	"POST /v1/identity/signin/proposals/{id}/approve":         "---YY",
	"GET /v1/identity/signin/file":                            "---YY",
	"GET /v1/identity/signin/helm":                            "---YY",
	"POST /v1/identity/signin/helm/approve":                   "---YY",
	"GET /v1/ingress/dns":                                     "---YY",
	"GET /v1/js-bundles":                                      "---YY",
	"GET /v1/js-bundles/{id}":                                 "---YY",
	"GET /v1/metrics":                                         "---YY",
	"GET /v1/node/upgrade-prepare":                            "---YY",
	"GET /v1/node/upgrade":                                    "---YY",
	"GET /v1/runtimes":                                        "---YY",
	"GET /v1/sandboxes":                                       "---YY",
	"GET /v1/sandboxes/{id}":                                  "-ssYY",
	"GET /v1/sandboxes/{id}/audit":                            "---YY",
	"GET /v1/sandboxes/{id}/custom-domains":                   "---YY",
	"GET /v1/sandboxes/{id}/custom-domains/dns":               "---YY",
	"GET /v1/sandboxes/{id}/mounts":                           "---YY",
	"GET /v1/sandboxes/{id}/network/learned":                  "---YY",
	"GET /v1/sandboxes/{id}/network/usage":                    "---YY",
	"GET /v1/snapshots":                                       "---YY",
	"GET /v1/snapshots/{id}":                                  "---YY",
	"GET /v1/teams/{team}/quota":                              "---YY",
	"GET /v1/templates":                                       "---YY",
	"GET /v1/templates/{id}":                                  "---YY",
	"GET /v1/tokens":                                          "---YY",
	"GET /v1/tokens/{id}":                                     "---YY",
	"GET /v1/warm-pools":                                      "---YY",
	"GET /v1/warm-pools/{image...}":                           "---YY",
	"GET /v1/wasm-modules":                                    "---YY",
	"GET /v1/wasm-modules/{id}":                               "---YY",
	"GET /v1/whoami":                                          "Y--YY",
	"HEAD /v1/cluster/internal/secrets/{sandboxID}":           "-YY--",
	"HEAD /v1/cluster/upgrade/files/{sha256}":                 "---YY",
	"HEAD /v1/node/upgrade/files/{sha256}":                    "---YY",
	"PATCH /v1/sandboxes/{id}/network/limits":                 "---YY",
	"POST /daytona/sandbox":                                   "---YY",
	"POST /daytona/sandbox/{idOrName}/autoarchive/{interval}": "---YY",
	"POST /daytona/sandbox/{idOrName}/autodelete/{interval}":  "---YY",
	"POST /daytona/sandbox/{idOrName}/autostop/{interval}":    "---YY",
	"POST /daytona/sandbox/{idOrName}/resize":                 "---YY",
	"POST /daytona/sandbox/{idOrName}/snapshot":               "---YY",
	"POST /daytona/sandbox/{idOrName}/start":                  "---YY",
	"POST /daytona/sandbox/{idOrName}/stop":                   "---YY",
	"POST /daytona/snapshots":                                 "---YY",
	"POST /daytona/volumes":                                   "---YY",
	"POST /e2b/sandboxes":                                     "---YY",
	"POST /e2b/sandboxes/{id}/connect":                        "---YY",
	"POST /e2b/sandboxes/{id}/pause":                          "---YY",
	"POST /e2b/sandboxes/{id}/snapshots":                      "---YY",
	"POST /e2b/sandboxes/{id}/timeout":                        "---YY",
	"POST /e2b/v2/sandboxes":                                  "---YY",
	"POST /e2b/v2/sandboxes/{id}/connect":                     "---YY",
	"POST /v1/admin/reconcile":                                "---YY",
	"POST /v1/audit/verify":                                   "---YY",
	"POST /v1/cluster/adopt":                                  "---YY",
	"POST /v1/cluster/brake/release":                          "---YY",
	"POST /v1/cluster/tokens/uncarry":                         "---YY",
	"POST /v1/cluster/gateway-signer/approval-key/rotate":     "---YY",
	"POST /v1/cluster/gateway-signer/reset/ack":               "---YY",
	"POST /v1/identity/floor/reset":                           "---YY",
	"POST /v1/action-log/command-gates/lower":                 "---YY",
	"POST /v1/cluster/internal/apply":                         "-YY--",
	"POST /v1/cluster/internal/action-log/confirm":            "-YY--", // the handler refuses all but a gateway
	"POST /v1/cluster/internal/action-log/match":              "-YY--", // a gateway answers a worker or gateway only
	"POST /v1/cluster/internal/artifact-catalog":              "-YY--",
	"POST /v1/cluster/internal/artifact-catalog/epoch":        "-YY--",
	"POST /v1/cluster/internal/ca-key":                        "-YY--",
	"POST /v1/cluster/internal/egress-profiles/read":          "-YY--",
	"POST /v1/cluster/internal/egress-profiles/write":         "-YY--",
	"POST /v1/cluster/internal/gateway-keys":                  "-YY--",
	"POST /v1/cluster/internal/signin/approve":                "-YY--",
	"POST /v1/cluster/internal/identity/read":                 "-YY--",
	"POST /v1/cluster/internal/identity/release-nonce":        "-YY--",
	"POST /v1/cluster/internal/identity/release":              "-YY--",
	"POST /v1/cluster/internal/identity/sign":                 "-YY--",
	"POST /v1/cluster/internal/identity/write":                "-YY--",
	"POST /v1/cluster/internal/join/write":                    "-YY--",
	"POST /v1/cluster/internal/placements-by-ids":             "-YY--",
	"POST /v1/cluster/internal/placements/owned-recovery":     "-YY--",
	"POST /v1/cluster/internal/placements/page":               "-YY--",
	"POST /v1/cluster/internal/placements/query":              "-YY--",
	"POST /v1/cluster/internal/placements/reassign-stuck":     "-YY--",
	"POST /v1/cluster/internal/placements/spec-summaries":     "-YY--",
	"POST /v1/cluster/internal/renew-cert":                    "-YY--",
	"POST /v1/cluster/internal/run-states":                    "-YY--",
	"POST /v1/cluster/internal/sandbox-tokens/sign":           "-YY--",
	"POST /v1/cluster/internal/secrets":                       "-YY--",
	"POST /v1/cluster/internal/select-placement":              "-YY--",
	"POST /v1/cluster/internal/team-quotas/read":              "-YY--",
	"POST /v1/cluster/internal/team-quotas/write":             "-YY--",
	"POST /v1/cluster/internal/tokens/write":                  "-YY--",
	"POST /v1/cluster/internal/upgrade-prepare":               "-YY--",
	"POST /v1/cluster/internal/warm-pools/read":               "-YY--",
	"POST /v1/cluster/internal/warm-pools/write":              "-YY--",
	"POST /v1/cluster/join-tokens":                            "s--YY",
	"POST /v1/cluster/leader/transfer":                        "---YY",
	"POST /v1/cluster/nodes/{id}/cordon":                      "s--YY",
	"POST /v1/cluster/nodes/{id}/backup":                      "---YY", // the handler refuses C too (over the link: TestClusterNodeBackupRefusals)
	"POST /v1/cluster/nodes/{id}/drain":                       "---YY",
	"POST /v1/cluster/nodes/{id}/evacuate":                    "s--YY",
	"POST /v1/cluster/nodes/{id}/gone":                        "s--YY",
	"POST /v1/cluster/nodes/{id}/move":                        "-YY--",
	"POST /v1/cluster/nodes/{id}/restore-holds":               "-YY--",
	"POST /v1/cluster/nodes/{id}/storage-retired":             "---YY",
	"POST /v1/cluster/nodes/{id}/uncordon":                    "---YY",
	"POST /v1/cluster/nodes/{id}/upgrade-prepare":             "s--YY",
	"POST /v1/cluster/nodes/{id}/upgrade":                     "-YY--",
	"POST /v1/cluster/orphans/{id}/reclaim-local":             "---YY",
	"POST /v1/cluster/upgrade":                                "---YY",
	"POST /v1/cluster/upgrade/finalize":                       "---YY",
	"POST /v1/cluster/sub-ca-renewal":                         "---YY",
	"POST /v1/cluster/sub-ca-renewal/certificate":             "Y--YY",
	"POST /v1/cluster/sub-ca-renewal/installed":               "---YY",
	"POST /v1/cluster/upgrade/operator":                       "Y--YY",
	"POST /v1/cluster/edge-acme-dns/next-login/ack":           "Y--YY", // the handler then refuses C and F (next_login_callers_test.go)
	"PUT /v1/cluster/edge-acme-dns/next-login":                "---YY",
	"DELETE /v1/cluster/edge-acme-dns/next-login":             "---YY",
	"POST /v1/cluster/edge-state":                             "Y--YY", // the handler then refuses C and F (edge_state_callers_test.go)
	"POST /v1/cluster/upgrade/resume":                         "---YY",
	"POST /v1/cluster/upgrade/rollback":                       "---YY",
	"POST /v1/cluster/upgrade/signing/end-old-tokens":         "---YY",
	"POST /v1/cluster/upgrade/signing/start":                  "---YY",
	"POST /v1/cluster/upgrade/stop":                           "---YY",
	"POST /v1/cluster/wasm-migrate":                           "---YY",
	"POST /v1/identity/keys/rotate":                           "---YY",
	"POST /v1/images/build":                                   "---YY",
	"POST /v1/js-bundles":                                     "---YY",
	"POST /v1/network/policy/check":                           "---YY",
	"POST /v1/node/upgrade-prepare":                           "---YY",
	"POST /v1/node/upgrade":                                   "---YY",
	"POST /v1/sandboxes":                                      "---YY",
	"POST /v1/sandboxes/{id}/custom-domains":                  "---YY",
	"POST /v1/sandboxes/{id}/ports/{port}":                    "---YY",
	"POST /v1/sandboxes/{id}/resize":                          "---YY",
	"POST /v1/sandboxes/{id}/snapshot":                        "---YY",
	"POST /v1/sandboxes/{id}/start":                           "---YY",
	"POST /v1/sandboxes/{id}/stop":                            "---YY",
	"POST /v1/sandboxes/{id}/tokens":                          "---YY",
	"POST /v1/sandboxes/{id}/tokens/revoke":                   "---YY",
	"POST /v1/snapshots":                                      "---YY",
	"POST /v1/templates":                                      "---YY",
	"POST /v1/templates/{id}/rebuild":                         "---YY",
	"POST /v1/tokens":                                         "---YY",
	"POST /v1/tokens/renew":                                   "Y--YY", // the handler then refuses C and F (TestRenewTokenCallers)
	"POST /v1/wasm-modules":                                   "---YY",
	"POST /v1/wasm-modules/push":                              "---YY",
	"PUT /daytona/sandbox/{idOrName}/labels":                  "---YY",
	"PUT /e2b/sandboxes/{id}/network":                         "---YY",
	"PUT /v1/cluster/create-control":                          "---YY",
	"GET /v1/cluster/signin/proposals":                        "---YY",
	"POST /v1/cluster/signin/proposals":                       "---YY",
	"DELETE /v1/cluster/signin/proposals/{id}":                "---YY",
	"GET /v1/cluster/signin/file":                             "---YY",
	"PUT /v1/cluster/internal/wasm-migrate/{id}/import":       "-YY--",
	"PUT /v1/cluster/upgrade/files/{sha256}":                  "---YY",
	"PUT /v1/egress-profiles/{name}":                          "---YY",
	"PUT /v1/identity/roles/{tag}":                            "---YY",
	"PUT /v1/node/upgrade/files/{sha256}":                     "---YY",
	"PUT /v1/sandboxes/{id}/lifecycle":                        "---YY",
	"PUT /v1/sandboxes/{id}/network/policy":                   "---YY",
	"PUT /v1/teams/{team}/quota":                              "---YY",
	"PUT /v1/warm-pools/{image...}":                           "---YY",
}

// The five callers, in the table's order.
var enrollmentScopeCallers = []string{"E", "W", "G", "C", "F"}

// enrollmentScopeCluster is the cell's server for the table: srv-1 (this
// node) and srv-2 are servers, wkr-* and gw-* its workers and gateways, and
// any other ID a node it does not know.
type enrollmentScopeCluster struct{ *nodeRoleCluster }

func (c *enrollmentScopeCluster) NodeMayBeServer(id string) bool {
	id = strings.TrimSpace(id)
	return id == "" || strings.HasPrefix(id, "srv-")
}

func (c *enrollmentScopeCluster) NodeIsWorkerOrGateway(id string) bool {
	id = strings.TrimSpace(id)
	return strings.HasPrefix(id, "wkr-") || strings.HasPrefix(id, "gw-")
}

// enrollmentScopeServer is a cell's server API with a store, the scope
// cluster, and the two tokens the table uses.
func enrollmentScopeServer(t *testing.T) *Server {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, PATToken: "pat-token", IdentityEnabled: true, MCPEnabled: true}
	svc := service.New(cfg, discardLogger(), st, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(&enrollmentScopeCluster{&nodeRoleCluster{Noop: cluster.NewNoop("srv-1", "http://srv-1", "")}})
	tokens := stubCredential{prefix: "avm_", kind: controlplane.PrincipalToken, accept: map[string]controlplane.Access{
		"avm_enrollment": tokenAccess(controlplane.FleetTeam, controlplane.RoleEnrollment),
		"avm_admin_all":  tokenAccess(controlplane.FleetTeam, controlplane.RoleAdmin),
	}}
	return NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil, WithCredentialAuthenticator(controlplane.PrincipalToken, tokens))
}

// asCaller makes req a call by one of the table's callers.
func asCaller(req *http.Request, caller string) *http.Request {
	req.RemoteAddr = "203.0.113.7:51000"
	switch caller {
	case "E":
		req.Header.Set("Authorization", "Bearer avm_enrollment")
	case "W":
		req = asNode(req, "wkr-1", controlplane.NodeRoleWorker)
		req.RemoteAddr = "10.0.0.9:7002"
	case "G":
		req = asNode(req, "gw-1", controlplane.NodeRoleIngress)
		req.RemoteAddr = "10.0.0.9:7002"
	case "C":
		req.Header.Set("Authorization", "Bearer avm_admin_all")
		req = req.WithContext(cluster.ContextArrivedOverLink(req.Context()))
	case "F":
		req.Header.Set("Authorization", "Bearer pat-token")
	}
	return req
}

// enrollmentScopeRequests is every request the table asks a route about:
// the registry's samples, each node id the callers might name for {id}
// (themselves, the other data-plane node, a server), and for the join-token
// route each role's body.
func enrollmentScopeRequests(pattern, caller string) []*http.Request {
	reqs := sampleRequests(pattern)
	method, path, found := strings.Cut(pattern, " ")
	if !found {
		method, path = http.MethodGet, pattern
	}
	if strings.Contains(path, "/cluster/nodes/{id}") || strings.Contains(path, "/cluster/members/{id}") {
		for _, id := range []string{"wkr-1", "gw-1", "srv-2"} {
			reqs = append(reqs, httptest.NewRequest(method, strings.Replace(path, "{id}", id, 1), nil))
		}
	}
	if pattern == "POST "+cluster.PublicJoinTokensPath {
		for _, body := range []string{`{"role":"worker"}`, `{"role":"ingress"}`, `{"role":"server"}`} {
			reqs = append(reqs, httptest.NewRequest(method, path, strings.NewReader(body)))
		}
	}
	if pattern == "GET /v1/sandboxes/{id}" && (caller == "W" || caller == "G") {
		// The SSH gateway's read of a sandbox's row: its own node forwards
		// it to the owner, with the marker. As itself a node may not read
		// it (#2015), so this is the request the grant serves.
		fwd := sampleRequests(pattern)[0]
		fwd.Header.Set(cluster.HeaderForwarded, "1")
		fwd.Header.Set(cluster.HeaderCaller, cluster.CallerNode)
		reqs = append(reqs, fwd)
	}
	if strings.HasPrefix(path, "/v1/sandboxes/{id}/sessions") && (caller == "W" || caller == "G") {
		// A session the SSH gateway bridged for this sandbox's key holder.
		bridged := sampleRequests(pattern)[0]
		bridged.Header.Set(cluster.HeaderForwarded, "1")
		bridged.Header.Set(cluster.HeaderCaller, cluster.CallerNode)
		bridged.Header.Set(cluster.HeaderSSHGateway, auditlog.SSHGatewayCall{SandboxID: "x1"}.Encode())
		reqs = append(reqs, bridged)
	}
	return reqs
}

// scopeDecision is one answer the route table gave, and the route that gave it.
type scopeDecision struct {
	pattern string
	call    apihttp.RouteCall
}

// enrollmentScopeRow drives one route with every caller and every request
// through the server's whole stack (the mux, the header guard, authenticate
// → authorize), and reads the route table's answer at the audit seam; no
// handler runs.
func enrollmentScopeRow(t *testing.T, mux *http.ServeMux, h http.Handler, pattern string, decided *[]scopeDecision) string {
	t.Helper()
	row := make([]byte, 0, len(enrollmentScopeCallers))
	for _, caller := range enrollmentScopeCallers {
		allowed, refused := 0, 0
		for _, sample := range enrollmentScopeRequests(pattern, caller) {
			// A fresh request each time: a grant may read the body.
			*decided = nil
			req := asCaller(sample, caller)
			if _, matched := mux.Handler(req); matched != pattern {
				// A Runloop sample for the other devboxes pattern.
				continue
			}
			rec, panicked := serveRecover(h, req)
			var ok bool
			switch {
			case len(*decided) == 1:
				if got := (*decided)[0].pattern; got != pattern {
					t.Fatalf("%s %s reached %s, not %s", req.Method, req.URL, got, pattern)
				}
				ok = (*decided)[0].call.Allowed
			case len(*decided) > 1:
				t.Fatalf("%s %s: decided %d times", req.Method, req.URL, len(*decided))
			default:
				// Refused before the route table (401), or a route with no
				// audit seam (/mcp): read its answer. A handler that ran (or
				// panicked here) got past the table.
				ok = panicked || (rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden)
			}
			if ok {
				allowed++
			} else {
				refused++
			}
		}
		switch {
		case allowed+refused == 0:
			t.Fatalf("%s: no request reached it as %s", pattern, caller)
		case refused == 0:
			row = append(row, 'Y')
		case allowed == 0:
			row = append(row, '-')
		default:
			row = append(row, 's')
		}
	}
	return string(row)
}

func TestEnrollmentScopeTable(t *testing.T) {
	server := enrollmentScopeServer(t)
	var decided []scopeDecision
	server.audit = func(_ http.ResponseWriter, r *http.Request, call apihttp.RouteCall, _ http.Handler) {
		decided = append(decided, scopeDecision{pattern: r.Pattern, call: call})
	}
	routes := registeredRoutes(t, server)
	// The server's own stack, as NewServer builds it, with the seam above.
	mux := http.NewServeMux()
	server.registerRoutes(mux)
	h := loggingMiddleware(server.logger, server.clusterControlHeaderGuard(mux))
	var patterns []string
	for pattern, rh := range routes {
		if _, ok := apihttp.RouteOf(rh); ok {
			patterns = append(patterns, pattern)
		}
	}
	sort.Strings(patterns)
	if len(patterns) < 200 {
		t.Fatalf("only %d routes: the table is vacuous", len(patterns))
	}
	granted := map[string]int{}
	for _, pattern := range patterns {
		got := enrollmentScopeRow(t, mux, h, pattern, &decided)
		want, ok := enrollmentScopeRows[pattern]
		switch {
		case !ok:
			t.Errorf("%s has no row; add it after checking who may call it:\n\t%q: %q,", pattern, pattern, got)
		case got != want:
			t.Errorf("%s: %s, want %s (callers %s)", pattern, got, want, strings.Join(enrollmentScopeCallers, ""))
		}
		for i, c := range got {
			if c != '-' {
				granted[enrollmentScopeCallers[i]]++
			}
		}
	}
	for pattern := range enrollmentScopeRows {
		if _, ok := routes[pattern]; !ok {
			t.Errorf("enrollmentScopeRows has a row for %s, which is no longer registered", pattern)
		}
	}
	t.Logf("routes each caller may call (some or all requests): %v", granted)
}

// joinScopeCluster is the cell's server with join tokens: it records the
// roles it was asked for, and who for. links says whether it takes links
// from gateways.
type joinScopeCluster struct {
	*enrollmentScopeCluster
	asked, by []string
	links     bool
}

func (c *joinScopeCluster) ServesLink() bool { return c.links }

func (c *joinScopeCluster) CreateJoinToken(_ context.Context, req cluster.JoinTokenCreateRequest) (cluster.JoinTokenCreated, error) {
	c.asked, c.by = append(c.asked, req.Role), append(c.by, req.CreatedBy)
	return cluster.JoinTokenCreated{}, nil
}

func (c *joinScopeCluster) ListJoinTokens(context.Context) (cluster.JoinTokenList, error) {
	return cluster.JoinTokenList{}, nil
}

func (c *joinScopeCluster) RevokeJoinToken(context.Context, string) error { return nil }

// joinScopeHandler is the cell's server API, end to end, over c.
func joinScopeHandler(t *testing.T, c cluster.Client) http.Handler {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, PATToken: "pat-token", IdentityEnabled: true}
	svc := service.New(cfg, discardLogger(), st, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(c)
	tokens := stubCredential{prefix: "avm_", kind: controlplane.PrincipalToken, accept: map[string]controlplane.Access{
		"avm_enrollment": tokenAccess(controlplane.FleetTeam, controlplane.RoleEnrollment),
		"avm_admin_all":  tokenAccess(controlplane.FleetTeam, controlplane.RoleAdmin),
		"avm_admin_acme": tokenAccess("acme", controlplane.RoleAdmin),
		"avm_operator":   operatorTokenAccess(),
	}}
	oidc := stubCredential{prefix: "eyJ", kind: controlplane.PrincipalOIDC, accept: map[string]controlplane.Access{
		"eyJadmin": oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin),
	}}
	return NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil,
		WithCredentialAuthenticator(controlplane.PrincipalToken, tokens),
		WithCredentialAuthenticator(controlplane.PrincipalOIDC, oidc)).Handler()
}

// On a cell's server, a server join token goes only to a fleet admin that
// is not the enrollment credential and did not come over the link. The
// enrollment credential is stopped by the route table; an admin token for
// team *, and even the operator token, over the link by the handler. On a
// cell that takes links, a direct call gets one only with a fleet
// credential: the admin token or the Kubernetes operator's own API token,
// Aerol's own. A team's admin is refused by the route table; an SSO fleet
// admin and any other admin token for team * by the handler. A cell that takes no links is as before. The worker and
// gateway tokens the remote operator needs still work.
func TestServerJoinTokenRefusedOverTheLink(t *testing.T) {
	const linkCell, flatCell = true, false
	for _, tc := range []struct {
		name, bearer, role string
		overLink, links    bool
		want               int
		why                string
	}{
		{"enrollment, server", "avm_enrollment", "server", false, linkCell, http.StatusForbidden, "role enrollment cannot fleet.admin"},
		{"enrollment over the link, server", "avm_enrollment", "server", true, linkCell, http.StatusForbidden, "role enrollment cannot fleet.admin"},
		{"enrollment, worker", "avm_enrollment", "worker", false, linkCell, http.StatusCreated, ""},
		{"enrollment over the link, ingress", "avm_enrollment", "ingress", true, linkCell, http.StatusCreated, ""},
		{"admin token for team * over the link, server", "avm_admin_all", "server", true, linkCell, http.StatusForbidden, "came over the link"},
		{"admin token for team * over the link, worker", "avm_admin_all", "worker", true, linkCell, http.StatusCreated, ""},
		{"operator token over the link, server", "pat-token", "server", true, linkCell, http.StatusForbidden, "came over the link"},
		{"operator token on a link cell, server", "pat-token", "server", false, linkCell, http.StatusCreated, ""},
		// Any admin may make an admin token for team *, so on a link cell
		// it is not enough: only the operator's own token is (R2-A).
		{"admin token for team * on a link cell, server", "avm_admin_all", "server", false, linkCell, http.StatusForbidden, "takes links"},
		{"operator's own token on a link cell, server", "avm_operator", "server", false, linkCell, http.StatusCreated, ""},
		{"operator's own token over the link, server", "avm_operator", "server", true, linkCell, http.StatusForbidden, "came over the link"},
		{"team admin on a link cell, server", "avm_admin_acme", "server", false, linkCell, http.StatusForbidden, "cannot fleet.admin"},
		{"sso fleet admin on a link cell, server", "eyJadmin", "server", false, linkCell, http.StatusForbidden, "takes links"},
		{"sso fleet admin on a link cell, ingress", "eyJadmin", "ingress", false, linkCell, http.StatusCreated, ""},
		{"operator token, no links, server", "pat-token", "server", false, flatCell, http.StatusCreated, ""},
		{"admin token for team *, no links, server", "avm_admin_all", "server", false, flatCell, http.StatusCreated, ""},
		{"sso fleet admin, no links, server", "eyJadmin", "server", false, flatCell, http.StatusCreated, ""},
		{"team admin, no links, server", "avm_admin_acme", "server", false, flatCell, http.StatusForbidden, "cannot fleet.admin"},
	} {
		c := &joinScopeCluster{enrollmentScopeCluster: &enrollmentScopeCluster{&nodeRoleCluster{Noop: cluster.NewNoop("srv-1", "http://srv-1", "")}}, links: tc.links}
		h := joinScopeHandler(t, c)
		req := httptest.NewRequest(http.MethodPost, cluster.PublicJoinTokensPath, strings.NewReader(`{"role":"`+tc.role+`","ttl":"1h"}`))
		req.Header.Set("Authorization", "Bearer "+tc.bearer)
		req.RemoteAddr = "127.0.0.1:51000"
		if tc.overLink {
			req = req.WithContext(cluster.ContextArrivedOverLink(req.Context()))
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want || (tc.want == http.StatusCreated) != (len(c.asked) == 1) {
			t.Fatalf("%s: %d %s (cluster asked for %v)", tc.name, rec.Code, rec.Body.String(), c.asked)
		}
		if tc.why != "" && !strings.Contains(rec.Body.String(), tc.why) {
			t.Fatalf("%s: refusal %s", tc.name, rec.Body.String())
		}
	}
}

// operatorTokenAccess is the Kubernetes operator's own API token as the
// token authenticator gives it: admin, team *, named as the operator names
// it (opTokenName).
func operatorTokenAccess() controlplane.Access {
	a := tokenAccess(controlplane.FleetTeam, controlplane.RoleAdmin)
	a.Principal.Name = opTokenName
	return a
}

// The Kubernetes operator's server-pod path, end to end on a cell's server:
// real tokens in a token index, the real token authenticator, the
// operator-token placement rule, the route table and the handler. On a
// cell that takes links, the operator's own token and the PAT get a server
// join token; an ordinary admin token for team * does not. On a cell that
// takes no links, both tokens do, as before.
func TestOperatorTokenServerJoinTokenOnALinkCell(t *testing.T) {
	set, operator, ordinary := opTokens(t)
	for _, tc := range []struct {
		name   string
		links  bool
		bearer string
		want   int
	}{
		{"operator's token, link cell", true, operator, http.StatusCreated},
		{"PAT, link cell", true, "pat-token", http.StatusCreated},
		{"ordinary admin token for team *, link cell", true, ordinary, http.StatusForbidden},
		{"operator's token, no links", false, operator, http.StatusCreated},
		{"ordinary admin token for team *, no links", false, ordinary, http.StatusCreated},
	} {
		st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, PATToken: "pat-token"}
		svc := service.New(cfg, discardLogger(), st, nil, nil, nil, nil, nil, nil)
		c := &joinScopeCluster{enrollmentScopeCluster: &enrollmentScopeCluster{&nodeRoleCluster{Noop: cluster.NewNoop("srv-1", "http://srv-1", "")}}, links: tc.links}
		svc.AttachCluster(c)
		h := opNode(set, cfg, svc).Handler()
		req := httptest.NewRequest(http.MethodPost, cluster.PublicJoinTokensPath, strings.NewReader(`{"role":"server","ttl":"10m0s","reusable":false,"created_by":"aerolvm-operator:srv-1"}`))
		req.Header.Set("Authorization", "Bearer "+tc.bearer)
		req.RemoteAddr = "10.0.0.5:51000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		_ = st.Close()
		if rec.Code != tc.want || (tc.want == http.StatusCreated) != (len(c.asked) == 1 && c.asked[0] == "server") {
			t.Fatalf("%s: %d %s (cluster asked for %v)", tc.name, rec.Code, rec.Body.String(), c.asked)
		}
	}
}

// Single-node and non-BYOC clusters do not change: on every route, for
// every request, the operator token and every built-in role decide exactly
// as their permission says. The enrollment grants open nothing to them and
// close nothing.
func TestEnrollmentLeavesExistingCredentialsAlone(t *testing.T) {
	for name, server := range map[string]*Server{
		"single node":  matrixServer(),
		"flat cluster": enrollmentScopeServer(t),
	} {
		var decided []apihttp.RouteCall
		server.audit = func(_ http.ResponseWriter, _ *http.Request, call apihttp.RouteCall, _ http.Handler) {
			decided = append(decided, call)
		}
		routes := registeredRoutes(t, server)
		bearers := []string{"pat-token", "avm_viewer_payments", "avm_runner_payments", "avm_viewer_all", "avm_runner_all", "avm_auditor", "eyJadmin", "eyJviewer_payments"}
		if name == "flat cluster" {
			bearers = []string{"pat-token", "avm_admin_all"}
		}
		checked := 0
		for pattern, h := range routes {
			rh, ok := apihttp.RouteOf(h)
			if !ok || pattern == "/mcp" {
				continue
			}
			for _, bearer := range bearers {
				access, known := matrixPrincipals[bearer]
				switch bearer {
				case "pat-token":
					access, known = controlplane.OperatorAccess(), true
				case "avm_admin_all":
					access, known = tokenAccess(controlplane.FleetTeam, controlplane.RoleAdmin), true
				}
				if !known {
					t.Fatalf("no access for %s", bearer)
				}
				for _, sample := range enrollmentScopeRequests(pattern, "F") {
					sample.Header.Set("Authorization", "Bearer "+bearer)
					sample.RemoteAddr = "127.0.0.1:51000"
					decided = nil
					serveRecover(h, sample)
					if len(decided) != 1 {
						t.Fatalf("%s: %s %s as %s decided %d times", name, sample.Method, sample.URL, bearer, len(decided))
					}
					if want := access.Can(rh.PermissionFor(sample)); decided[0].Allowed != want {
						t.Errorf("%s: %s %s as %s: allowed=%v, want %v", name, sample.Method, sample.URL, bearer, decided[0].Allowed, want)
					}
					checked++
				}
			}
		}
		if checked < 400 {
			t.Fatalf("%s: only %d cells checked", name, checked)
		}
	}
}
