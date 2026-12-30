package aerolapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/subcawire"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// fakeServer answers like sandboxd's admin API and records each call.
func fakeServer(t *testing.T) (*Client, *[]string) {
	t.Helper()
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" && r.URL.Path != "/ready" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/ready":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/v1/cluster/leader":
			_, _ = w.Write([]byte(`{"leader":"s0"}`))
		case r.URL.Path == "/v1/cluster/join-tokens":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["reusable"] != false || body["role"] != "worker" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"token":"abc.def","ca_cert_hash":"sha256:1","join_urls":["https://s0:7003"]}`))
		case r.URL.Path == "/v1/cluster/nodes/w1":
			_, _ = w.Write([]byte(`{"node_id":"w1","alive":true,"capacity":{"cpu_budget":8,"reserved_cpu":3,"memory_budget_mb":1000,"reserved_memory_mb":1200}}`))
		case r.URL.Path == "/v1/cluster/nodes/nope":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"cluster: unknown node"}`))
		case r.URL.Path == "/v1/cluster/members":
			_, _ = w.Write([]byte(`{"members":[{"node_id":"w1"}]}`))
		case r.URL.Path == "/v1/cluster/nodes/w1/audit-export":
			_, _ = w.Write([]byte(`{"configured":true,"backend":"s3","lag_bytes":42,"caught_up":false}`))
		case r.URL.Path == "/v1/cluster/nodes/old/audit-export":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`404 page not found`))
		case r.URL.Path == "/v1/cluster/nodes/w1/evacuate":
			_, _ = w.Write([]byte(`{"moved":["sb-1"],"remaining_movable":0,"done":true}`))
		case r.URL.Path == upgradewire.ClusterUpgradePath && r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == upgradewire.ClusterUpgradePath && r.Method == http.MethodPost:
			if r.URL.Query().Get("driver") != "operator" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"kubernetes_managed","reason":"the operator upgrades it"}`))
				return
			}
			var req upgradewire.ApplyRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(upgradewire.Rollout{TargetVersion: req.Version, Source: req.Source})
		case r.URL.Path == upgradewire.ClusterUpgradeRollbackPath:
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == upgradewire.ClusterLeaderTransferPath && r.Method == http.MethodPost:
			var req upgradewire.LeaderTransferRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.To != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"leader":"s1","term":7}`))
		case r.URL.Path == upgradewire.ClusterUpgradeSigningPath && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"on":false,"active_fsm_ops_version":31,"needs_fsm_ops_version":19}`))
		case r.URL.Path == upgradewire.ClusterUpgradeOperatorPath && r.Method == http.MethodPost:
			var req upgradewire.OperatorVersionReport
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(upgradewire.OperatorVersionReport{Version: req.Version, Changed: true})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL+"/", "tok"), &calls
}

func TestClient(t *testing.T) {
	c, calls := fakeServer(t)
	ctx := context.Background()
	if !c.Ready(ctx) {
		t.Fatal("not ready")
	}
	if l, err := c.Leader(ctx); err != nil || l != "s0" {
		t.Fatalf("leader = %q %v", l, err)
	}
	if err := c.Adopt(ctx); err != nil {
		t.Fatal(err)
	}
	tok, err := c.MintJoinToken(ctx, "worker", "30m", "op")
	if err != nil || tok.Token != "abc.def" || tok.JoinURLs[0] != "https://s0:7003" {
		t.Fatalf("token = %+v %v", tok, err)
	}
	n, err := c.GetNode(ctx, "w1")
	if err != nil || n.Capacity.FreeCPU() != 5 || n.Capacity.FreeMemoryMB() != 0 {
		t.Fatalf("node = %+v %v", n, err)
	}
	if _, err := c.GetNode(ctx, "nope"); !IsStatus(err, http.StatusNotFound) || !strings.Contains(err.Error(), "unknown node") {
		t.Fatalf("missing node = %v", err)
	}
	if m, err := c.Members(ctx); err != nil || len(m) != 1 {
		t.Fatalf("members = %v %v", m, err)
	}
	for _, f := range []func(context.Context, string) error{c.Cordon, c.Uncordon, c.Gone} {
		if err := f(ctx, "w1"); err != nil {
			t.Fatal(err)
		}
	}
	if res, err := c.Evacuate(ctx, "w1", EvacuateRequest{StopRemaining: true}); err != nil || !res.Done || res.Moved[0] != "sb-1" {
		t.Fatalf("evacuate = %+v %v", res, err)
	}
	if st, err := c.AuditExport(ctx, "w1"); err != nil || !st.Configured || st.Backend != "s3" || st.LagBytes != 42 || st.CaughtUp {
		t.Fatalf("audit export = %+v %v", st, err)
	}
	if _, err := c.AuditExport(ctx, "old"); !IsStatus(err, http.StatusNotFound) {
		t.Fatalf("a server from before the route = %v, want a 404", err)
	}
	if err := c.DeleteNode(ctx, "w1", true); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteNode(ctx, "nope", false); err != nil {
		t.Fatalf("deleting a node that is gone already = %v", err)
	}
	if ro, err := c.Rollout(ctx); err != nil || ro != nil {
		t.Fatalf("no rollout = %v %v", ro, err)
	}
	if fv, err := c.ActiveFSMOpsVersion(ctx); err != nil || fv != 31 {
		t.Fatalf("active version = %d %v", fv, err)
	}
	if _, err := New(c.BaseURL, "wrong").ActiveFSMOpsVersion(ctx); !IsStatus(err, http.StatusUnauthorized) {
		t.Fatalf("a refused read = %v", err)
	}
	if rep, err := c.ReportOperatorVersion(ctx, "v0.8.0"); err != nil || rep.Version != "v0.8.0" || !rep.Changed {
		t.Fatalf("operator version report = %+v %v", rep, err)
	}
	if _, err := New(c.BaseURL, "wrong").ReportOperatorVersion(ctx, "v0.8.0"); !IsStatus(err, http.StatusUnauthorized) {
		t.Fatalf("a refused report = %v", err)
	}
	ro, err := c.ApplyImages(ctx, "v0.7.2", upgradewire.ApplyRequest{Files: map[string]string{"x": "y"}})
	if err != nil || ro.TargetVersion != "v0.7.2" || ro.Source != upgradewire.SourceImages {
		t.Fatalf("apply = %+v %v", ro, err)
	}
	// Refusals reach the caller as they are; a 404 is "no rollout" only
	// on the read.
	if _, err := New(c.BaseURL, "wrong").ApplyImages(ctx, "v0.7.2", upgradewire.ApplyRequest{}); !IsStatus(err, http.StatusUnauthorized) {
		t.Fatalf("a refused apply = %v", err)
	}
	if ro, err := New(c.BaseURL, "wrong").Rollout(ctx); ro != nil || !IsStatus(err, http.StatusUnauthorized) {
		t.Fatalf("a refused read = %+v %v", ro, err)
	}
	if err := c.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// No target: Raft picks the most up-to-date other voter.
	if tr, err := c.TransferLeadership(ctx); err != nil || tr.Leader != "s1" || tr.Term != 7 {
		t.Fatalf("leader transfer = %+v %v", tr, err)
	}
	if _, err := New(c.BaseURL, "wrong").TransferLeadership(ctx); !IsStatus(err, http.StatusUnauthorized) {
		t.Fatalf("a refused transfer = %v", err)
	}
	want := []string{"POST /v1/cluster/nodes/w1/cordon", "POST /v1/cluster/upgrade?driver=operator", "DELETE /v1/cluster/nodes/w1?force=true"}
	joined := strings.Join(*calls, "\n")
	for _, w := range want {
		if !strings.Contains(joined, w) {
			t.Fatalf("calls lack %q:\n%s", w, joined)
		}
	}
	// A refusal keeps its code and reason.
	bad := New(c.BaseURL, "wrong")
	err = bad.Adopt(ctx)
	if !IsStatus(err, http.StatusUnauthorized) || IsCode(err, "x") {
		t.Fatalf("unauthorized = %v", err)
	}
	e := &Error{Status: 409, Code: "kubernetes_managed", Reason: "the operator upgrades it"}
	if !strings.Contains(e.Error(), "kubernetes_managed: the operator") {
		t.Fatal(e.Error())
	}
	if (&Client{BaseURL: "http://127.0.0.1:1"}).Ready(ctx) {
		t.Fatal("nothing listens there")
	}
}

// A server that stops answering holds a quick call CallTimeout, not the
// HTTP client's minutes; an evacuate pass, which may take minutes, is
// bound only by the HTTP client (review R3).
func TestCallTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/cluster/nodes/w1/evacuate" {
			time.Sleep(150 * time.Millisecond)
			_, _ = w.Write([]byte(`{"done":true}`))
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	c := New(srv.URL, "tok")
	if c.CallTimeout != DefaultCallTimeout || c.HTTP.Timeout != EvacuateTimeout {
		t.Fatalf("defaults: call %s, http %s", c.CallTimeout, c.HTTP.Timeout)
	}
	c.CallTimeout = 50 * time.Millisecond
	start := time.Now()
	if _, err := c.GetNode(context.Background(), "w1"); err == nil {
		t.Fatal("a call to a server that never answers returned no error")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the call waited %s", d)
	}
	res, err := c.Evacuate(context.Background(), "w1", EvacuateRequest{})
	if err != nil || !res.Done {
		t.Fatalf("an evacuate pass longer than CallTimeout: %+v %v", res, err)
	}
	// A zero CallTimeout (a hand-made Client) leaves the call to ctx.
	c.CallTimeout = 0
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if c.Ready(ctx) {
		t.Fatal("ready from a server that never answers")
	}
}

// A server since node_deleted reads a node `aerolvm delete node` removed as
// a 404 with that code in the v1 error envelope (models.ErrorResponse). A
// node it has no trace of, and a server from before the code, answer a plain
// 404, which IsNodeDeleted must not take for a delete. The upgrade routes
// keep their own envelope, the code in "error" and the words in "reason".
func TestIsNodeDeleted(t *testing.T) {
	// The body apihttp.WriteErrorCode writes for it.
	deletedBody, err := json.Marshal(models.ErrorResponse{Error: "cluster: unknown node: it was deleted", Code: models.ErrorCodeNodeDeleted})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		status       int
		body         string
		deleted      bool
		code, reason string
	}{
		{name: "a deleted node", status: http.StatusNotFound, body: string(deletedBody),
			deleted: true, code: models.ErrorCodeNodeDeleted, reason: "cluster: unknown node: it was deleted"},
		{name: "a server from before the code", status: http.StatusNotFound, body: `{"error":"cluster: unknown node: it was deleted"}`,
			code: "cluster: unknown node: it was deleted", reason: "cluster: unknown node: it was deleted"},
		{name: "no trace of the node", status: http.StatusNotFound, body: `{"error":"cluster: unknown node"}`,
			code: "cluster: unknown node", reason: "cluster: unknown node"},
		{name: "the code on another status", status: http.StatusConflict, body: `{"error":"x","code":"node_deleted"}`,
			code: models.ErrorCodeNodeDeleted, reason: "x"},
		{name: "an upgrade route's refusal", status: http.StatusConflict, body: `{"error":"kubernetes_managed","reason":"the operator upgrades it"}`,
			code: upgradewire.ErrCodeKubernetesManaged, reason: "the operator upgrades it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, err := New(srv.URL, "tok").GetNode(context.Background(), "w1")
			var e *Error
			if !errors.As(err, &e) || e.Status != tc.status || e.Code != tc.code || e.Reason != tc.reason {
				t.Fatalf("error = %#v, want status %d, code %q, reason %q", err, tc.status, tc.code, tc.reason)
			}
			if got := IsNodeDeleted(err); got != tc.deleted {
				t.Fatalf("IsNodeDeleted = %v, want %v (%v)", got, tc.deleted, err)
			}
		})
	}
	if IsNodeDeleted(nil) || IsNodeDeleted(errors.New("dial: refused")) {
		t.Fatal("no answer is not a delete")
	}
}

// A credential the server refuses with 401 is sent once more as Fallback,
// with the same body: servers made before and after enterprise mode was
// turned on take different ones. Any other refusal, or a fallback equal to
// the token, is not retried.
func TestFallbackCredential(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		seen = append(seen, auth+" "+string(body))
		switch {
		case r.URL.Path == "/v1/cluster/nodes/busy/cordon":
			w.WriteHeader(http.StatusServiceUnavailable)
		case auth == "new":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "old")
	c.Fallback = "new"
	if _, err := c.MintJoinToken(context.Background(), "worker", "10m", "op"); err != nil {
		t.Fatalf("mint with a refused token and a good fallback: %v", err)
	}
	if len(seen) != 2 || !strings.HasPrefix(seen[0], "old {") || seen[1] != "new"+seen[0][len("old"):] {
		t.Fatalf("calls = %q: want the token, then the fallback with the same body", seen)
	}
	seen = nil
	if err := c.Cordon(context.Background(), "busy"); !IsStatus(err, http.StatusServiceUnavailable) || len(seen) != 1 {
		t.Fatalf("a 503 was retried: %v %q", err, seen)
	}
	seen = nil
	c.Token, c.Fallback = "bad", "bad"
	if err := c.WhoAmI(context.Background()); !IsStatus(err, http.StatusUnauthorized) || len(seen) != 1 {
		t.Fatalf("the same credential was sent twice: %v %q", err, seen)
	}
	seen = nil
	c.Fallback = ""
	if err := c.WhoAmI(context.Background()); !IsStatus(err, http.StatusUnauthorized) || len(seen) != 1 {
		t.Fatalf("no fallback: %v %q", err, seen)
	}
}

// The token routes the operator's own API token uses.
func TestTokenRoutes(t *testing.T) {
	var calls []string
	created := `{"id":"tok_1","name":"aerolvm-operator-1","role":"admin","team":"*","created_at":"2026-11-17T12:00:00Z","expires_at":"2026-12-17T12:00:00Z","token":"avm_s"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		switch {
		case r.Method == http.MethodPost && strings.Contains(string(body), `"name":"empty"`):
			_, _ = w.Write([]byte(`{"id":"tok_2"}`))
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(created))
		case r.URL.Path == "/v1/tokens/tok_gone":
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/v1/tokens/tok_err":
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/v1/whoami":
			_, _ = w.Write([]byte(`{"principal":"token:tok_1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/tokens":
			_, _ = w.Write([]byte(`{"tokens":[` + created + `,{"id":"tok_3","name":"aerolvm-operator-3","created_by":"tok_1"}]}`))
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "tok")
	// The sweep reads each token's parent (created_by) from the list.
	list, err := c.ListTokens(context.Background())
	if err != nil || len(list) != 2 || list[1].CreatedBy != "tok_1" || list[0].CreatedBy != "" || list[0].CreatedAt.IsZero() {
		t.Fatalf("list = %+v %v", list, err)
	}
	calls = nil
	got, err := c.CreateToken(context.Background(), "aerolvm-operator-1", "admin", "*", "720h0m0s")
	if err != nil || got.ID != "tok_1" || got.Token != "avm_s" || !got.ExpiresAt.Equal(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("create = %+v %v", got, err)
	}
	var req map[string]string
	if err := json.Unmarshal([]byte(strings.SplitN(calls[0], " ", 3)[2]), &req); err != nil ||
		req["name"] != "aerolvm-operator-1" || req["role"] != "admin" || req["team"] != "*" || req["expires_in"] != "720h0m0s" {
		t.Fatalf("create body = %v %v", req, err)
	}
	if _, err := c.CreateToken(context.Background(), "empty", "admin", "*", "1h"); err == nil {
		t.Fatal("a created token without its secret was taken")
	}
	for id, ok := range map[string]bool{"tok_1": true, "tok_gone": true, "tok_err": false} {
		if err := c.RevokeToken(context.Background(), id); (err == nil) != ok {
			t.Errorf("revoke %s: %v", id, err)
		}
	}
	if err := c.WhoAmI(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// TestCredentialRoutes: Self reads the credential's own times, and
// RenewToken asks for its successor. Both send Token only: a Fallback sent
// on a 401 would describe, or renew, another credential. A refusal keeps
// its status and code.
func TestCredentialRoutes(t *testing.T) {
	var seen []string
	refuse := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization")+" "+string(body))
		switch {
		case r.Header.Get("Authorization") != "Bearer avm_old":
			w.WriteHeader(http.StatusUnauthorized)
		case refuse:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"the account is closed","code":"credential_renewal_refused"}`))
		case r.URL.Path == "/v1/whoami":
			_, _ = w.Write([]byte(`{"principal":{"kind":"token","id":"tok_old"},"role":"enrollment","team":"*","expires_at":"2027-03-01T00:00:00Z","created_at":"2026-12-01T00:00:00Z"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/tokens/renew":
			_, _ = w.Write([]byte(`{"id":"tok_new","role":"enrollment","team":"*","created_at":"2027-01-30T00:00:00Z","expires_at":"2027-04-30T00:00:00Z","renewed_from":"tok_old","token":"avm_new"}`))
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "avm_old")
	c.Fallback = "avm_admin"
	me, err := c.Self(context.Background())
	if err != nil || me.Principal.ID != "tok_old" || me.Role != "enrollment" || me.CreatedAt == nil || me.ExpiresAt == nil ||
		!me.CreatedAt.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) || !me.ExpiresAt.Equal(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("self = %+v %v", me, err)
	}
	got, err := c.RenewToken(context.Background())
	if err != nil || got.ID != "tok_new" || got.Token != "avm_new" || !got.ExpiresAt.Equal(time.Date(2027, 4, 30, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("renew = %+v %v", got, err)
	}
	if want := []string{"GET /v1/whoami Bearer avm_old ", "POST /v1/tokens/renew Bearer avm_old "}; strings.Join(seen, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %q, want %q", seen, want)
	}

	refuse = true
	if _, err := c.RenewToken(context.Background()); !IsStatus(err, http.StatusForbidden) || !IsCode(err, "credential_renewal_refused") {
		t.Fatalf("a refused renewal: %v", err)
	}
	// A 401 is not sent again with Fallback.
	seen = nil
	c.Token = "avm_gone"
	if _, err := c.Self(context.Background()); !IsStatus(err, http.StatusUnauthorized) || len(seen) != 1 {
		t.Fatalf("self with a refused credential: %v, calls %q", err, seen)
	}
	if _, err := c.RenewToken(context.Background()); !IsStatus(err, http.StatusUnauthorized) || len(seen) != 2 {
		t.Fatalf("renew with a refused credential: %v, calls %q", err, seen)
	}
}

// An answer with no secret is refused.
func TestRenewTokenNeedsItsSecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id":"tok_new"}`))
	}))
	defer srv.Close()
	if _, err := New(srv.URL, "avm_old").RenewToken(context.Background()); err == nil {
		t.Fatal("a renewed credential without its secret was taken")
	}
}

// A server that refuses the fallback as an admin token sent from off its
// own pod (SB_PAT_SCOPE=host) does not get it again from this client
// (review S1).
func TestFallbackStopsAfterAHostScopeRefusal(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		seen = append(seen, auth)
		w.WriteHeader(http.StatusUnauthorized)
		if auth == "pat" {
			_, _ = w.Write([]byte(`{"error":"the operator token works only on this host; sign in with ` + "`aerolvm login --sso`" + ` or use a named token"}`))
			return
		}
		_, _ = w.Write([]byte(`{"error":"unauthorized","reason":"unknown_or_revoked"}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "tok")
	c.Fallback = "pat"
	for i := 0; i < 3; i++ {
		_ = c.WhoAmI(context.Background())
	}
	if strings.Join(seen, ",") != "tok,pat,tok,tok" {
		t.Fatalf("sent %q: the admin token went again after the server refused it as off-host", seen)
	}
}

// Any other refusal of the fallback (an unknown token, a server catching
// up) does not stop the next call from sending it.
func TestFallbackKeptAfterAnotherRefusal(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized","reason":"unknown_or_revoked"}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "tok")
	c.Fallback = "pat"
	_ = c.WhoAmI(context.Background())
	_ = c.WhoAmI(context.Background())
	if strings.Join(seen, ",") != "tok,pat,tok,pat" {
		t.Fatalf("sent %q", seen)
	}
}

// The upgrade pre-step's call (plans/firecracker-v1.18-kvm.md §4.3): a POST
// of the budget and op to the node's cluster route, through any server. A
// server or node from before the route answers 404, which the caller reads
// as nothing to wait for.
func TestUpgradePrepare(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.EscapedPath()+" "+string(raw))
		if r.URL.Path != "/v1/cluster/nodes/w1/upgrade-prepare" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(upgradewire.UpgradePrepareStatus{Op: "swap-v0.7.13", State: upgradewire.PrepareRunning, Found: 4})
	}))
	defer srv.Close()
	c := New(srv.URL, "tok")
	st, err := c.UpgradePrepare(context.Background(), "w1", upgradewire.UpgradePrepareRequest{Op: "swap-v0.7.13", Budget: "2m30s"})
	if err != nil || st.State != upgradewire.PrepareRunning || st.Found != 4 {
		t.Fatalf("prepare = %+v %v", st, err)
	}
	if want := `POST /v1/cluster/nodes/w1/upgrade-prepare {"budget":"2m30s","op":"swap-v0.7.13"}`; got[0] != want {
		t.Fatalf("call = %q, want %q", got[0], want)
	}
	if _, err := c.UpgradePrepare(context.Background(), "old", upgradewire.UpgradePrepareRequest{}); !IsStatus(err, http.StatusNotFound) {
		t.Fatalf("a node from before the route = %v, want a 404", err)
	}
	// An id is one path segment, whatever it holds.
	_, _ = c.UpgradePrepare(context.Background(), "a/b", upgradewire.UpgradePrepareRequest{})
	if !strings.Contains(got[len(got)-1], "/v1/cluster/nodes/a%2Fb/upgrade-prepare") {
		t.Fatalf("escaped call = %q", got[len(got)-1])
	}
	// The read: GET, no body.
	if st, err := c.UpgradePrepareStatus(context.Background(), "w1"); err != nil || st.Op != "swap-v0.7.13" {
		t.Fatalf("status = %+v %v", st, err)
	}
	if want := "GET /v1/cluster/nodes/w1/upgrade-prepare "; got[len(got)-1] != want {
		t.Fatalf("read = %q, want %q", got[len(got)-1], want)
	}
	if _, err := c.UpgradePrepareStatus(context.Background(), "a/b"); !IsStatus(err, http.StatusNotFound) || !strings.Contains(got[len(got)-1], "a%2Fb") {
		t.Fatalf("escaped read = %v %q", err, got[len(got)-1])
	}
}

// The sub-CA renewal's four calls: each its route, method and body; a
// cell with no renewal (404) reads as none; a refusal keeps its code.
func TestSubCARenewal(t *testing.T) {
	ctx := context.Background()
	var got []string
	none := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+string(raw))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && none:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"no renewal"}`)
		case r.URL.Path == subcawire.SubCARenewalCertificatePath && strings.Contains(string(raw), "wide"):
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"error":"wider","code":"sub_ca_refused"}`)
		default:
			_ = json.NewEncoder(w).Encode(subcawire.Renewal{ID: "abc", CSR: "csr", RequestedAt: 1})
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "tok")
	if rec, err := c.SubCARenewal(ctx); rec != nil || err != nil {
		t.Fatalf("no renewal = %+v %v", rec, err)
	}
	none = false
	if rec, err := c.SubCARenewal(ctx); err != nil || rec == nil || rec.ID != "abc" {
		t.Fatalf("read = %+v %v", rec, err)
	}
	if rec, err := c.RequestSubCARenewal(ctx, subcawire.RequestBody{CSR: "csr", Current: "cur"}); err != nil || rec.ID != "abc" {
		t.Fatalf("request = %+v %v", rec, err)
	}
	if _, err := c.SignSubCARenewal(ctx, subcawire.CertificateBody{ID: "abc", Certificate: "crt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignSubCARenewal(ctx, subcawire.CertificateBody{ID: "abc", Certificate: "wide"}); !IsCode(err, subcawire.ErrCodeRefused) {
		t.Fatalf("refused = %v", err)
	}
	if _, err := c.SubCARenewalInstalled(ctx, "abc"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"GET " + subcawire.SubCARenewalPath + " ",
		"GET " + subcawire.SubCARenewalPath + " ",
		"POST " + subcawire.SubCARenewalPath + ` {"csr":"csr","current":"cur"}`,
		"POST " + subcawire.SubCARenewalCertificatePath + ` {"id":"abc","certificate":"crt"}`,
		"POST " + subcawire.SubCARenewalCertificatePath + ` {"id":"abc","certificate":"wide"}`,
		"POST " + subcawire.SubCARenewalInstalledPath + ` {"id":"abc"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	none = true
	if _, err := New(srv.URL, "tok").SubCARenewal(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	if _, err := c.SubCARenewal(ctx); err == nil {
		t.Fatal("a closed server answered")
	}
}

// The new acme-dns login: the read sends the token and no body, the ack
// sends the fulldomain and the state only, and the cell's refusals come
// back as errors the controller can tell apart (an old cell's 404, another
// login's 409).
func TestNextACMEDNSLoginRoutes(t *testing.T) {
	var seen []string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization")+" "+string(body))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case status == http.StatusNotFound:
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`404 page not found`))
		case status != http.StatusOK:
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"other_login","reason":"the cell holds another new login"}`))
		case r.Method == http.MethodGet && r.URL.Path == edgedns.NextLoginPath:
			_, _ = w.Write([]byte(`{"login":{"username":"u-1","password":"pw-1","subdomain":"sd-1","fulldomain":"sd-1.acme.aerol.net"},"ack":"stored"}`))
		case r.Method == http.MethodPost && r.URL.Path == edgedns.NextLoginAckPath:
			_, _ = w.Write([]byte(`{"fulldomain":"sd-1.acme.aerol.net","ack":"switched","serving":true}`))
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "avm_enr")
	ctx := context.Background()

	got, err := c.NextACMEDNSLogin(ctx)
	if err != nil || got.Login == nil || got.Login.Password != "pw-1" || got.Login.FullDomain != "sd-1.acme.aerol.net" || got.Ack != edgedns.AckStored {
		t.Fatalf("read = %+v %v", got, err)
	}
	st, err := c.AckNextACMEDNSLogin(ctx, edgedns.NextLoginAck{FullDomain: "sd-1.acme.aerol.net", State: edgedns.AckSwitched})
	if err != nil || st.FullDomain != "sd-1.acme.aerol.net" || st.Ack != edgedns.AckSwitched || !st.Serving {
		t.Fatalf("ack = %+v %v", st, err)
	}
	want := []string{
		"GET " + edgedns.NextLoginPath + " Bearer avm_enr ",
		"POST " + edgedns.NextLoginAckPath + ` Bearer avm_enr {"fulldomain":"sd-1.acme.aerol.net","state":"switched"}`,
	}
	if strings.Join(seen, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %q, want %q", seen, want)
	}

	status = http.StatusNotFound
	if _, err := c.NextACMEDNSLogin(ctx); !IsStatus(err, http.StatusNotFound) {
		t.Fatalf("an old cell's read: %v, want a 404", err)
	}
	status = http.StatusConflict
	if _, err := c.AckNextACMEDNSLogin(ctx, edgedns.NextLoginAck{FullDomain: "sd-9.acme.aerol.net", State: edgedns.AckStored}); !IsCode(err, edgedns.ErrCodeOtherLogin) {
		t.Fatalf("an ack for another login: %v, want %s", err, edgedns.ErrCodeOtherLogin)
	}
}
