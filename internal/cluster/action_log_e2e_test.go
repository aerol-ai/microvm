package cluster_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// actionLogE2ECase is one InApply route's call. setup puts the state the
// call changes in place first (it is not a call: it writes no event).
// path and body may name what the last 2xx answer held (prev). bearer is
// the caller's token: the PAT when empty.
type actionLogE2ECase struct {
	pattern string
	setup   func(t *testing.T)
	path    func(prev map[string]any) string
	body    func(prev map[string]any) string
	bearer  *string
	// repeatIsNew: the same call again makes a new thing (another
	// token), so it writes a second in-apply event.
	repeatIsNew bool
}

// actionLogNotOnAServer are InApply rows a remote cell's server refuses,
// so their raft write never runs there. Each names where it runs. The test
// calls each one to prove the refusal, so a row that starts to work on a
// server must move into the cases.
var actionLogNotOnAServer = map[string]string{
	// The two key rotations change keys only the customer's gateways keep,
	// and the reset ack answers the signer there. The edge runs on servers
	// only, and the leader drops a gateway's stamp; B logs them under the
	// gateway operator's name.
	"POST /v1/cluster/gateway-signer/approval-key/rotate": "a signer gateway (#2119)",
	"POST /v1/cluster/gateway-signer/reset/ack":           "a signer gateway (#2140)",
	"POST /v1/identity/keys/rotate":                       "the customer's gateways, which keep the cloud-identity keys",
	// The identity-file approvals sign with the approval key, which only
	// a signer gateway holds; the cell's write is the gateway's call.
	"POST /v1/identity/signin/proposals/{id}/approve": "a signer gateway (#2168)",
	"POST /v1/identity/signin/helm/approve":           "a signer gateway (#2168)",
	// The identity floor reset moves a gateway's or a worker's own floor;
	// only that node's operator calls it, on its local listener. It logs an
	// identity_approval audit record there.
	"POST /v1/identity/floor/reset": "a gateway or a worker of a remote cell (#2228)",
	// The lowering of a command-call gate's latch is a gateway's or a
	// worker's own; only its operator calls it, on its local listener. It
	// logs an action_log_command_gate audit record there (#2691).
	"POST /v1/action-log/command-gates/lower": "a gateway or a worker of a remote cell (#2691)",
}

// TestActionLogEveryInApplyRouteLogsInItsApply is the full stack: the
// real API handler of a remote cell's server, its real service and the
// cell's real Raft leader. Each InApply route's call must answer 2xx and
// leave two events with the call's id: the in-apply event its own raft
// write carried, which proves the handler passed its request context all
// the way down, and the edge's outcome. A new InApply route fails the
// test until it has a case here.
func TestActionLogEveryInApplyRouteLogsInItsApply(t *testing.T) {
	orch, cfg := cluster.RemoteCellServerForTest(t)
	if !cfg.RemoteCell() {
		t.Fatal("the lab's orchestrator is not a remote cell")
	}
	// Only the calls below and their setups move the rollout and the brake.
	cluster.StopLeaderLoopsForTest(orch)
	// Identity on, as on a cell that takes API tokens: the token
	// authenticator joins the chain only then.
	cfg.IdentityEnabled = true
	cfg.IdentityIssuerURL = "https://cell.example"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), "orch-1.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	// The server's control ring: it seals the sandbox-token signing seed.
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	svc := service.New(cfg, logger, st, nil, nil, nil, cipher, nil, nil)
	svc.AttachCluster(orch)
	// The API-token authenticator, as the daemon wires it.
	h := api.NewServer(logger, svc, nil, nil, cfg, "pat-token", nil,
		api.WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(svc.APITokenLookup(), logger))).Handler()
	ctx := context.Background()

	// call serves one request as the PAT (or bearer) and answers the code
	// and the JSON object it answered.
	call := func(method, path, body string, bearer *string) (int, map[string]any, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		auth := "pat-token"
		if bearer != nil {
			auth = *bearer
		}
		req.Header.Set("Authorization", "Bearer "+auth)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out, strings.TrimSpace(rec.Body.String())
	}

	// A named person for the brake release and the create control: a
	// customer's admin token. A gateway makes it and sends it to the cell
	// (a remote cell's server makes no such token, #2110), so the test
	// writes it to the cell as the gateway's write arrives. (The server
	// stores a gateway's signature without checking it, so the test sends
	// none: the lab has no active version for signed tokens.)
	var person string
	mintPerson := func(t *testing.T) {
		tok, err := identitywire.NewAPIToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		hash, now := tok.SecretHash(), time.Now().UTC()
		rec := identity.TokenRecord{ID: tok.ID, Name: "ops-lead", Role: controlplane.RoleAdmin, CreatedBy: "gateway",
			CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour), SecretHash: hash[:]}
		if _, err := orch.WriteAPIToken(ctx, cluster.APITokenWriteRequest{Token: rec}); err != nil {
			t.Fatal(err)
		}
		person = tok.Plaintext()
	}
	// On a remote cell the create control is Aerol's: a fleet ticket's,
	// or the cell's operator token's. A server still makes that token.
	var operator string
	mintOperator := func(t *testing.T) {
		code, out, raw := call("POST", "/v1/tokens", `{"name":"aerolvm-operator-e2e","role":"admin","team":"*","expires_in":"1d"}`, nil)
		if code/100 != 2 || str(out["token"]) == "" {
			t.Fatalf("operator token: %d %s", code, raw)
		}
		operator = str(out["token"])
	}
	// The customer's operator renews its own enrollment credential
	// (#2300): the call is the credential's.
	var enrollment string
	mintEnrollment := func(t *testing.T) {
		code, out, raw := call("POST", "/v1/tokens", `{"name":"cell-renew","role":"enrollment","team":"*","expires_in":"1d"}`, nil)
		if code/100 != 2 || str(out["token"]) == "" {
			t.Fatalf("enrollment token: %d %s", code, raw)
		}
		enrollment = str(out["token"])
	}
	csr, current, signed := cluster.SubCARenewalForTest(t, orch)
	reclaim := func(t *testing.T) {
		cluster.OrphanForTest(t, orch, "sb-reclaim", orch.SelfNodeID())
		if err := st.Create(ctx, &models.Sandbox{ID: "sb-reclaim", Image: "alpine", Status: models.SandboxStatusStarted}); err != nil {
			t.Fatal(err)
		}
	}
	secondRollout := func(t *testing.T) {
		cluster.RolloutToForTest(t, orch, upgradewire.StateRolledBack)
		req := upgradewire.ApplyRequest{Version: "v99.0.1", Source: upgradewire.SourceRelease, AllowDowntime: true, Hold: true,
			Files: map[string]string{"sandboxd": strings.Repeat("c", 64), "toolboxd": strings.Repeat("d", 64)}}
		if _, _, err := orch.ApplyRollout(ctx, "pat:op", req); err != nil {
			t.Fatal(err)
		}
		cluster.RolloutToForTest(t, orch, upgradewire.StateDone)
	}

	fixed := func(s string) func(map[string]any) string { return func(map[string]any) string { return s } }
	idOf := func(prefix string) func(map[string]any) string {
		return func(prev map[string]any) string { return prefix + str(prev["id"]) }
	}
	cases := []actionLogE2ECase{
		{pattern: "POST /v1/cluster/nodes/{id}/drain", path: fixed("/v1/cluster/nodes/w-1/drain")},
		{pattern: "POST /v1/cluster/nodes/{id}/uncordon", path: fixed("/v1/cluster/nodes/w-1/uncordon")},
		{pattern: "POST /v1/cluster/nodes/{id}/cordon", path: fixed("/v1/cluster/nodes/w-1/cordon")},
		{pattern: "PUT /v1/teams/{team}/quota", path: fixed("/v1/teams/payments/quota"), body: fixed(`{"max_sandboxes":5}`)},
		{pattern: "DELETE /v1/teams/{team}/quota", path: fixed("/v1/teams/payments/quota")},
		{pattern: "PUT /v1/warm-pools/{image...}", path: fixed("/v1/warm-pools/docker.io/library/alpine:3.20"), body: fixed(`{"depth":1}`)},
		{pattern: "DELETE /v1/warm-pools/{image...}", path: fixed("/v1/warm-pools/docker.io/library/alpine:3.20")},
		// On a remote cell a server makes only an enrollment token (or the
		// operator's); a customer's token is made at a gateway (#2110).
		{pattern: "POST /v1/tokens", path: fixed("/v1/tokens"), body: fixed(`{"name":"join","role":"enrollment","team":"*","expires_in":"1d"}`)},
		{pattern: "DELETE /v1/tokens/{id}", path: idOf("/v1/tokens/")},
		// A retry answers the same successor and changes nothing.
		{pattern: "POST /v1/tokens/renew", setup: mintEnrollment, path: fixed("/v1/tokens/renew"), bearer: &enrollment},
		{pattern: "POST /v1/cluster/tokens/uncarry", path: fixed("/v1/cluster/tokens/uncarry"), body: fixed(`{"ids":["tok_restored0001"]}`)},
		{pattern: "PUT /v1/identity/roles/{tag}", path: fixed("/v1/identity/roles/dev?team=payments"), body: fixed(`{"min_role":"runner"}`)},
		{pattern: "DELETE /v1/identity/roles/{tag}", path: fixed("/v1/identity/roles/dev?team=payments")},
		// Each call makes another token.
		{pattern: "POST /v1/cluster/join-tokens", path: fixed("/v1/cluster/join-tokens"), body: fixed(`{"role":"worker","ttl":"1h"}`), repeatIsNew: true},
		{pattern: "DELETE /v1/cluster/join-tokens/{id}", path: idOf("/v1/cluster/join-tokens/")},
		// A re-attest moves the node's fence forward: a change.
		{pattern: "POST /v1/cluster/nodes/{id}/storage-retired", path: fixed("/v1/cluster/nodes/w-gone/storage-retired"), body: fixed(`{"reason":"disk gone"}`), repeatIsNew: true},
		{pattern: "DELETE /v1/cluster/nodes/{id}/storage-retired", path: fixed("/v1/cluster/nodes/w-gone/storage-retired")},
		{pattern: "POST /v1/cluster/brake/release", setup: func(t *testing.T) { mintPerson(t); cluster.HoldBrakeForTest(t, orch, "w-1") },
			path: fixed("/v1/cluster/brake/release"), body: fixed(`{"reason":"zone lost"}`), bearer: &person},
		{pattern: "PUT /v1/cluster/create-control", setup: mintOperator, path: fixed("/v1/cluster/create-control"),
			body: fixed(`{"version":0,"paused":true,"pause_reason":"db migration"}`), bearer: &operator},
		// The console's proposal of an identity file, and its withdraw
		// (#2168 part 1): a retry of either changes nothing.
		{pattern: "POST /v1/cluster/signin/proposals", path: fixed("/v1/cluster/signin/proposals"),
			body: fixed(`{"id":"p-console","base_version":0,"content":"version: 1\nissuers:\n  - name: corp\n    display_name: Corp\n    url: https://idp.example.com\n    audiences: [cli]\n"}`)},
		{pattern: "DELETE /v1/cluster/signin/proposals/{id}", path: fixed("/v1/cluster/signin/proposals/p-console")},
		{pattern: "DELETE /v1/cluster/orphans/{id}", setup: func(t *testing.T) { cluster.OrphanForTest(t, orch, "sb-orphan", "w-dead") },
			path: fixed("/v1/cluster/orphans/sb-orphan")},
		{pattern: "POST /v1/cluster/orphans/{id}/reclaim-local", setup: reclaim, path: fixed("/v1/cluster/orphans/sb-reclaim/reclaim-local")},
		{pattern: "POST /v1/cluster/upgrade/signing/start", path: fixed("/v1/cluster/upgrade/signing/start")},
		{pattern: "POST /v1/cluster/upgrade/signing/end-old-tokens", path: fixed("/v1/cluster/upgrade/signing/end-old-tokens")},
		{pattern: "POST /v1/cluster/sub-ca-renewal", path: fixed("/v1/cluster/sub-ca-renewal"),
			body: fixed(jsonOf(t, map[string]string{"csr": csr, "current": current}))},
		{pattern: "POST /v1/cluster/sub-ca-renewal/certificate", path: fixed("/v1/cluster/sub-ca-renewal/certificate"),
			body: func(prev map[string]any) string {
				return jsonOf(t, map[string]string{"id": str(prev["id"]), "certificate": signed})
			}},
		{pattern: "POST /v1/cluster/sub-ca-renewal/installed", path: fixed("/v1/cluster/sub-ca-renewal/installed"),
			body: func(prev map[string]any) string { return jsonOf(t, map[string]string{"id": str(prev["id"])}) }},
		// The lab's active version is written (#2182), so the rollout below
		// checks the operator's version: it reports the target's.
		{pattern: "POST /v1/cluster/upgrade/operator", path: fixed("/v1/cluster/upgrade/operator"), body: fixed(`{"version":"v99.0.0"}`)},
		// The rollout's driver is stopped, so only these calls (and the
		// setups) move it.
		{pattern: "POST /v1/cluster/upgrade", path: fixed("/v1/cluster/upgrade"),
			body: fixed(`{"version":"v99.0.0","source":"release","allow_downtime":true,"hold":true,"pause_after":1,"files":{"sandboxd":"` +
				strings.Repeat("a", 64) + `","toolboxd":"` + strings.Repeat("b", 64) + `"}}`)},
		{pattern: "POST /v1/cluster/upgrade/resume", setup: func(t *testing.T) { cluster.RolloutToForTest(t, orch, upgradewire.StatePaused) },
			path: fixed("/v1/cluster/upgrade/resume")},
		{pattern: "POST /v1/cluster/upgrade/stop", path: fixed("/v1/cluster/upgrade/stop")},
		{pattern: "POST /v1/cluster/upgrade/rollback", path: fixed("/v1/cluster/upgrade/rollback")},
		{pattern: "POST /v1/cluster/upgrade/finalize", setup: secondRollout, path: fixed("/v1/cluster/upgrade/finalize")},
	}

	// Every InApply row on the API listener has a case, or says where it
	// runs instead.
	var covered []string
	for _, c := range cases {
		covered = append(covered, c.pattern)
	}
	for _, p := range routetable.Patterns(routetable.API) {
		row, _ := routetable.Lookup(routetable.API, p)
		if row.ActionLog != routetable.InApply || slices.Contains(covered, p) {
			continue
		}
		if _, elsewhere := actionLogNotOnAServer[p]; !elsewhere {
			t.Errorf("InApply route %q has no case here", p)
		}
	}
	// Each row left out is refused here, before any raft write.
	for p, where := range actionLogNotOnAServer {
		method, path, _ := strings.Cut(p, " ")
		before := orch.ActionLogSince(0, 0).Last
		if code, _, raw := call(method, path, "{}", nil); code/100 == 2 {
			t.Errorf("%s (for %s) answered %d on a server: %s", p, where, code, raw)
		}
		for _, e := range orch.ActionLogSince(before, 0).Events {
			if e.Phase == cluster.ActionLogPhaseInApply {
				t.Errorf("%s: a refused call wrote %+v", p, e)
			}
		}
	}

	var prev map[string]any
	for _, c := range cases {
		if c.setup != nil {
			c.setup(t)
		}
		method, _, _ := strings.Cut(c.pattern, " ")
		path, body := c.path(prev), ""
		if c.body != nil {
			body = c.body(prev)
		}
		before := orch.ActionLogSince(0, 0).Last
		code, out, raw := call(method, path, body, c.bearer)
		if code/100 != 2 {
			t.Errorf("%s: answered %d: %s", c.pattern, code, raw)
			continue
		}
		prev = out
		var phases []string
		var id string
		var firstUses []cluster.ActionLogEvent
		for _, e := range orch.ActionLogSince(before, 0).Events {
			if e.Action == cluster.ActionLogStarted {
				continue // the log's own first event, with the first call
			}
			if e.Action == cluster.ActionLogTokenFirstUse {
				// A token's first use: the system's own write, made in the
				// background after a token's first call (#2309). Checked
				// below: it is under a call of its own.
				firstUses = append(firstUses, e)
				continue
			}
			if id == "" {
				id = e.CallID
			}
			if e.CallID != id || e.Route != c.pattern {
				t.Errorf("%s: an event of another call: %+v", c.pattern, e)
			}
			phases = append(phases, e.Phase)
		}
		if want := []string{cluster.ActionLogPhaseInApply, cluster.ActionLogPhaseOutcome}; !slices.Equal(phases, want) {
			t.Errorf("%s: events %v, want %v", c.pattern, phases, want)
		}
		checkFirstUses(t, c.pattern, id, firstUses)

		// The same call again, as a retry sends it. Unless it makes a new
		// thing, it changes nothing, so it writes its outcome and no
		// in-apply event: the log holds what changed (#2098 R3-2).
		before = orch.ActionLogSince(0, 0).Last
		code, _, raw = call(method, path, body, c.bearer)
		var inApply []int
		var retryID string
		firstUses = firstUses[:0]
		for _, e := range orch.ActionLogSince(before, 0).Events {
			switch {
			case e.Action == cluster.ActionLogTokenFirstUse:
				firstUses = append(firstUses, e)
			case e.Phase == cluster.ActionLogPhaseInApply:
				inApply = append(inApply, cluster.OpAtForTest(t, orch, e.RaftIndex))
			}
			if e.Route == c.pattern && retryID == "" {
				retryID = e.CallID
			}
		}
		checkFirstUses(t, c.pattern, retryID, firstUses)
		want := 0
		if c.repeatIsNew {
			want = 1
		}
		if len(inApply) != want {
			t.Errorf("%s: a repeat (answered %d: %.120s) wrote %d in-apply events (ops %v), want %d", c.pattern, code, raw, len(inApply), inApply, want)
		}
	}
}

// checkFirstUses checks the first-use events written while one route's
// call ran: each is the system's own, under a call id of its own, never
// the route call's (callID), and names no route.
func checkFirstUses(t *testing.T, pattern, callID string, events []cluster.ActionLogEvent) {
	t.Helper()
	seen := map[string]bool{}
	for _, e := range events {
		if e.CallID == "" || e.CallID == callID || e.Route == pattern || seen[e.CallID] ||
			e.Actor != cluster.ActionLogActorSystem || e.ActorKind != cluster.ActionLogActorSystem {
			t.Errorf("%s: a first use not under a call of its own: %+v", pattern, e)
		}
		seen[e.CallID] = true
	}
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
