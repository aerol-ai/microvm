package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/fleetticket"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Fleet tickets on a remote cell (fleet_ticket.go): what a ticket opens,
// every way one is refused, and that nothing changes where tickets are off.

const ticketCell = "use1-acme-7"

func ticketKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

// remoteCellConfig is a server of a remote cell holding keys as its region
// keys (current, then next); with no keys, tickets are off.
func remoteCellConfig(keys ...ed25519.PrivateKey) config.Config {
	cfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443", ClusterNoSandboxRoutes: true}
	for _, k := range keys {
		cfg.FleetCellID = ticketCell
		cfg.FleetTicketKeys = append(cfg.FleetTicketKeys, k.Public().(ed25519.PublicKey))
	}
	return cfg
}

// probeCall is one call that got past authentication and authorization.
type probeCall struct {
	access controlplane.Access
	body   string
}

// ticketProbe mounts each fleet ticket route, and two routes that are the
// customer's admin's alone, behind s's own v1 Route(fleet.admin), over a
// handler that records the caller and the body it read. The real handlers
// need a cluster; the probe shows what reaches them.
func ticketProbe(s *Server) (http.Handler, func() []probeCall) {
	var mu sync.Mutex
	var calls []probeCall
	probe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, _ := controlplane.AccessFromContext(r.Context())
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, probeCall{access: a, body: string(b)})
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	})
	mux := http.NewServeMux()
	for pattern := range fleetTicketRoutes {
		mux.Handle(pattern, s.route(controlplane.PermFleetAdmin, probe))
	}
	for _, pattern := range []string{"DELETE /v1/cluster/nodes/{id}", "POST /v1/cluster/join-tokens"} {
		mux.Handle(pattern, s.route(controlplane.PermFleetAdmin, probe))
	}
	return mux, func() []probeCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]probeCall(nil), calls...)
	}
}

// ticketFor is a good ticket for req with body, naming action.
func ticketFor(t *testing.T, req *http.Request, body, action string) fleetticket.Ticket {
	t.Helper()
	id, err := fleetticket.NewID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	return fleetticket.Ticket{
		ID: id, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute),
		Cell: ticketCell, Action: action,
		Method: req.Method, Path: fleetticket.RequestPath(req.URL), BodySHA256: sha256.Sum256([]byte(body)),
		Actor: "Ana Lima <ana@aerol.ai>", Reason: "CHG-42 kernel patch",
	}
}

// bearerOf signs tk with key.
func bearerOf(t *testing.T, key ed25519.PrivateKey, tk fleetticket.Ticket) string {
	t.Helper()
	bearer, err := fleetticket.Sign(key, tk)
	if err != nil {
		t.Fatal(err)
	}
	return bearer
}

func newTicketRequest(method, target, body string) *http.Request {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rd)
	req.RemoteAddr = "203.0.113.9:4000"
	return req
}

func serveReq(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// setTicketAuth edits the server's ticket authenticator in place.
func setTicketAuth(t *testing.T, s *Server, edit func(*fleetTicketAuthenticator)) {
	t.Helper()
	for i, l := range s.authChain {
		if a, ok := l.auth.(fleetTicketAuthenticator); ok {
			edit(&a)
			s.authChain[i].auth = a
			return
		}
	}
	t.Fatal("no fleet ticket authenticator in the chain")
}

func hasTicketLink(s *Server) bool {
	for _, l := range s.authChain {
		if _, ok := l.auth.(fleetTicketAuthenticator); ok {
			return true
		}
	}
	return false
}

// Each route a ticket opens takes a good ticket for its own action, from
// the current key and from the next one (a KMS rotation), and the handler
// gets the caller and the exact body.
func TestFleetTicketTaken(t *testing.T) {
	current, next := ticketKey(1), ticketKey(2)
	s := NewServer(discardLogger(), nil, nil, nil, remoteCellConfig(current, next), "pat-token", nil)
	h, calls := ticketProbe(s)
	targets := map[string]struct{ target, body string }{
		"POST /v1/cluster/nodes/{id}/cordon":          {"/v1/cluster/nodes/w-1/cordon", ""},
		"POST /v1/cluster/nodes/{id}/drain":           {"/v1/cluster/nodes/w-1/drain", ""},
		"POST /v1/cluster/nodes/{id}/evacuate":        {"/v1/cluster/nodes/w-1/evacuate?dry_run=true", ""},
		"POST /v1/cluster/nodes/{id}/uncordon":        {"/v1/cluster/nodes/w%2F1/uncordon", ""},
		"POST /v1/cluster/nodes/{id}/upgrade-prepare": {"/v1/cluster/nodes/w-1/upgrade-prepare", `{"version":"v0.7.14"}`},
		"POST /v1/cluster/upgrade":                    {"/v1/cluster/upgrade?driver=operator", `{"version":"v0.7.14","batch":1}`},
		"POST /v1/cluster/upgrade/finalize":           {"/v1/cluster/upgrade/finalize", ""},
		"POST /v1/cluster/upgrade/resume":             {"/v1/cluster/upgrade/resume", ""},
		"POST /v1/cluster/upgrade/rollback":           {"/v1/cluster/upgrade/rollback", `{"reason":"canary failed"}`},
		"POST /v1/cluster/upgrade/stop":               {"/v1/cluster/upgrade/stop", ""},
		"POST /v1/cluster/leader/transfer":            {"/v1/cluster/leader/transfer", `{"to":"s-2"}`},
	}
	file := bytes.Repeat([]byte("release bytes "), 100_000) // 1.4 MB: over the body cap, named by its path
	sum := sha256.Sum256(file)
	targets["PUT /v1/cluster/upgrade/files/{sha256}"] = struct{ target, body string }{"/v1/cluster/upgrade/files/" + hex.EncodeToString(sum[:]), string(file)}
	if len(targets) != len(fleetTicketRoutes) {
		t.Fatalf("the test covers %d routes, the table opens %d", len(targets), len(fleetTicketRoutes))
	}
	n := 0
	for pattern, action := range fleetTicketRoutes {
		method, _, _ := strings.Cut(pattern, " ")
		for _, key := range []ed25519.PrivateKey{current, next} {
			req := newTicketRequest(method, targets[pattern].target, targets[pattern].body)
			tk := ticketFor(t, req, targets[pattern].body, action)
			req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, tk))
			before := authCounter(authRequests, string(controlplane.PrincipalFleetTicket), originPublic)
			rec := serveReq(h, req)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("%s %s: %d %s", pattern, req.URL, rec.Code, rec.Body.String())
			}
			n++
			got := calls()
			if len(got) != n {
				t.Fatalf("%s: the handler ran %d times, want %d", pattern, len(got), n)
			}
			call := got[n-1]
			wantKeyID, _ := signing.KeyID(key.Public())
			want := controlplane.FleetTicketCall{ID: tk.IDString(), Action: action, Actor: tk.Actor, Reason: tk.Reason, KeyID: wantKeyID}
			if call.access.Principal.Kind != controlplane.PrincipalFleetTicket || call.access.FleetTicket == nil ||
				*call.access.FleetTicket != want || call.access.Principal.ID != "fleet_ticket:"+tk.IDString() || call.access.HostCapable() {
				t.Fatalf("%s: caller %+v", pattern, call.access)
			}
			if call.body != targets[pattern].body {
				t.Fatalf("%s: the handler read %d bytes, want the %d the ticket names", pattern, len(call.body), len(targets[pattern].body))
			}
			if authCounter(authRequests, string(controlplane.PrincipalFleetTicket), originPublic)-before != 1 {
				t.Fatalf("%s: the accepted ticket was not counted under fleet_ticket", pattern)
			}
		}
	}
}

// errBody is a body whose read fails.
type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
func (errBody) Close() error             { return nil }

// Every refusal, with its status and the reason it is counted under. The
// handler never runs.
func TestFleetTicketRefusals(t *testing.T) {
	current, next, stranger := ticketKey(1), ticketKey(2), ticketKey(3)
	s := NewServer(discardLogger(), nil, nil, nil, remoteCellConfig(current, next), "pat-token", nil)
	h, calls := ticketProbe(s)
	const drain = "/v1/cluster/nodes/w-1/drain"
	big := strings.Repeat("x", maxTicketBody+1)
	file := []byte("release file")
	fileSum := sha256.Sum256(file)
	upload := "/v1/cluster/upgrade/files/" + hex.EncodeToString(fileSum[:])
	now := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name           string
		method, target string
		body           string // sent
		signedBody     *string
		action         string
		key            ed25519.PrivateKey
		edit           func(*fleetticket.Ticket)
		raw            func(good string) string // the bearer sent instead
		peer           *tls.ConnectionState
		forwarded      bool
		setBody        io.ReadCloser
		want           int
		reason         string
	}{
		{name: "malformed", raw: func(string) string { return fleetticket.Prefix + "!!!" }, want: 401, reason: "malformed"},
		{name: "another signed kind", raw: func(good string) string {
			raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(good, fleetticket.Prefix))
			payload, _, _ := signing.Verify(mustKeySet(t, current), signing.KindFleetTicket, raw)
			other, _ := signing.Sign(current, "placement-record", payload)
			return fleetticket.Prefix + base64.RawURLEncoding.EncodeToString(other)
		}, want: 401, reason: "malformed"},
		{name: "a key the cell does not hold", key: stranger, want: 401, reason: "unknown_key"},
		{name: "a changed signature", raw: func(good string) string {
			raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(good, fleetticket.Prefix))
			raw[len(raw)-1] ^= 1
			return fleetticket.Prefix + base64.RawURLEncoding.EncodeToString(raw)
		}, want: 401, reason: "bad_signature"},
		{name: "expired", edit: func(tk *fleetticket.Ticket) {
			tk.IssuedAt, tk.ExpiresAt = now.Add(-6*time.Minute), now.Add(-time.Minute)
		}, want: 401, reason: "expired"},
		{name: "issued two minutes ahead", edit: func(tk *fleetticket.Ticket) {
			tk.IssuedAt, tk.ExpiresAt = now.Add(2*time.Minute), now.Add(3*time.Minute)
		}, want: 401, reason: "not_yet_valid"},
		{name: "lives six minutes", edit: func(tk *fleetticket.Ticket) { tk.ExpiresAt = tk.IssuedAt.Add(6 * time.Minute) }, want: 401, reason: "too_long"},
		{name: "another cell", edit: func(tk *fleetticket.Ticket) { tk.Cell = "use1-other-1" }, want: 401, reason: "wrong_cell"},
		{name: "another action", action: "node.cordon", want: 403, reason: "wrong_action"},
		{name: "another target", edit: func(tk *fleetticket.Ticket) { tk.Path = "/v1/cluster/nodes/w-2/drain" }, want: 403, reason: "wrong_request"},
		{name: "another method", edit: func(tk *fleetticket.Ticket) { tk.Method = http.MethodPut }, want: 403, reason: "wrong_request"},
		{name: "a query the ticket does not name", target: drain + "?force=1", edit: func(tk *fleetticket.Ticket) { tk.Path = drain }, want: 403, reason: "wrong_request"},
		{name: "another body", body: `{"grace_seconds":0}`, signedBody: ptr(`{"grace_seconds":600}`), want: 403, reason: "wrong_body"},
		{name: "a body where the ticket names none", body: `{}`, signedBody: ptr(""), want: 403, reason: "wrong_body"},
		{name: "a body over 1 MiB", body: big, want: 413, reason: "body_too_large"},
		{name: "a body that cannot be read", setBody: errBody{}, want: 400, reason: "body_unreadable"},
		{name: "an upload whose ticket names other bytes", method: http.MethodPut, target: upload, body: string(file), signedBody: ptr("other bytes"), action: "rollout.upload-file", want: 403, reason: "wrong_body"},
		{name: "an upload path that is not a hash", method: http.MethodPut, target: "/v1/cluster/upgrade/files/not-hex", body: string(file), action: "rollout.upload-file", want: 403, reason: "wrong_body"},
		{name: "a route only the customer's admin may call", method: http.MethodDelete, target: "/v1/cluster/nodes/w-1", want: 403, reason: "wrong_route"},
		{name: "another customer-admin route, for its own request", target: "/v1/cluster/join-tokens", action: "node.drain", want: 403, reason: "wrong_route"},
		{name: "over the link, from a gateway", peer: peerTLSRole("gw-1", controlplane.NodeRoleIngress), want: 401, reason: "not_direct"},
		{name: "forwarded by a gateway", peer: peerTLSRole("gw-1", controlplane.NodeRoleIngress), forwarded: true, want: 401, reason: "not_direct"},
		{name: "forwarded by a worker", peer: peerTLSRole("w-9", controlplane.NodeRoleWorker), forwarded: true, want: 401, reason: "not_direct"},
		{name: "a server's own call", peer: peerTLSRole("s-2", controlplane.NodeRoleServer), want: 401, reason: "not_direct"},
		{name: "a forward marker with no peer", forwarded: true, want: 401, reason: "not_direct"},
		{name: "a certificate nobody verified", peer: &tls.ConnectionState{PeerCertificates: peerTLSRole("s-2", controlplane.NodeRoleServer).PeerCertificates}, forwarded: true, want: 401, reason: "not_direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			method, target, action, key := http.MethodPost, drain, "node.drain", current
			if tc.method != "" {
				method = tc.method
			}
			if tc.target != "" {
				target = tc.target
			}
			if tc.action != "" {
				action = tc.action
			}
			if tc.key != nil {
				key = tc.key
			}
			req := newTicketRequest(method, target, tc.body)
			signed := tc.body
			if tc.signedBody != nil {
				signed = *tc.signedBody
			}
			tk := ticketFor(t, req, signed, action)
			if tc.edit != nil {
				tc.edit(&tk)
			}
			bearer := bearerOf(t, key, tk)
			if tc.raw != nil {
				bearer = tc.raw(bearer)
			}
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.TLS = tc.peer
			if tc.forwarded {
				req.Header.Set(cluster.HeaderForwarded, "1")
			}
			if tc.setBody != nil {
				req.Body = tc.setBody
			}
			before, ran := authCounter(authFailures, "fleet_ticket", tc.reason), len(calls())
			rec := serveReq(h, req)
			if rec.Code != tc.want || !strings.Contains(rec.Body.String(), "fleet ticket refused") {
				t.Fatalf("%d %s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
			if got := authCounter(authFailures, "fleet_ticket", tc.reason) - before; got != 1 {
				t.Fatalf("counted %d times under {fleet_ticket,%s}, want 1", got, tc.reason)
			}
			if len(calls()) != ran {
				t.Fatal("the handler ran")
			}
		})
	}
}

func ptr(s string) *string { return &s }

func mustKeySet(t *testing.T, keys ...ed25519.PrivateKey) signing.KeySet {
	t.Helper()
	var pubs []crypto.PublicKey
	for _, k := range keys {
		pubs = append(pubs, k.Public())
	}
	ks, err := signing.NewKeySet(pubs...)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// A server takes a ticket once. A ticket refused for its request is not
// spent: the fleet manager can fix the call and send it again. A server of
// the cell forwarding the call (to the leader) is taken, and that server
// keeps its own record of the ids it took.
func TestFleetTicketReplay(t *testing.T) {
	key := ticketKey(1)
	s := NewServer(discardLogger(), nil, nil, nil, remoteCellConfig(key), "pat-token", nil)
	h, calls := ticketProbe(s)
	const stop = "/v1/cluster/upgrade/stop"
	req := newTicketRequest(http.MethodPost, stop, `{"why":"canary"}`)
	bearer := bearerOf(t, key, ticketFor(t, req, `{"why":"canary"}`, "rollout.stop"))

	send := func(body string, peer *tls.ConnectionState) int {
		req := newTicketRequest(http.MethodPost, stop, body)
		req.Header.Set("Authorization", "Bearer "+bearer)
		if peer != nil {
			req.TLS = peer
			req.Header.Set(cluster.HeaderForwarded, "1")
		}
		return serveReq(h, req).Code
	}
	if got := send(`{"why":"other"}`, nil); got != http.StatusForbidden {
		t.Fatalf("the wrong body: %d", got)
	}
	if got := send(`{"why":"canary"}`, nil); got != http.StatusAccepted {
		t.Fatalf("the ticket after a refused try: %d", got)
	}
	before := authCounter(authFailures, "fleet_ticket", "replay")
	if got := send(`{"why":"canary"}`, nil); got != http.StatusUnauthorized {
		t.Fatalf("the same ticket again: %d", got)
	}
	if got := send(`{"why":"canary"}`, peerTLSRole("s-2", controlplane.NodeRoleServer)); got != http.StatusUnauthorized {
		t.Fatalf("the same ticket forwarded by another server: %d", got)
	}
	if authCounter(authFailures, "fleet_ticket", "replay")-before != 2 || len(calls()) != 1 {
		t.Fatalf("replays counted %d, handler ran %d", authCounter(authFailures, "fleet_ticket", "replay")-before, len(calls()))
	}

	// Another server of the cell has its own cache: the forward of a call
	// it has not seen is taken there, as the leader takes a forward.
	leader := NewServer(discardLogger(), nil, nil, nil, remoteCellConfig(key), "pat-token", nil)
	lh, lcalls := ticketProbe(leader)
	fwd := newTicketRequest(http.MethodPost, stop, `{"why":"canary"}`)
	fwd.Header.Set("Authorization", "Bearer "+bearer)
	fwd.TLS = peerTLSRole("s-1", controlplane.NodeRoleServer)
	fwd.Header.Set(cluster.HeaderForwarded, "1")
	if rec := serveReq(lh, fwd); rec.Code != http.StatusAccepted || len(lcalls()) != 1 {
		t.Fatalf("a server's forward on another server: %d %s", rec.Code, rec.Body.String())
	}

	// A full cache refuses new tickets with a 503, never by forgetting a
	// live one.
	setTicketAuth(t, s, func(a *fleetTicketAuthenticator) { a.seen = newTicketReplayCache(0) })
	full := newTicketRequest(http.MethodPost, stop, "")
	full.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, full, "", "rollout.stop")))
	before = authCounter(authFailures, "fleet_ticket", "replay_cache_full")
	if rec := serveReq(h, full); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "60" ||
		authCounter(authFailures, "fleet_ticket", "replay_cache_full")-before != 1 {
		t.Fatalf("a full replay cache: %d %v %s", rec.Code, rec.Header(), rec.Body.String())
	}
}

func TestTicketReplayCache(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	c := newTicketReplayCache(2)
	a, b, d := [fleetticket.IDSize]byte{1}, [fleetticket.IDSize]byte{2}, [fleetticket.IDSize]byte{3}
	steps := []struct {
		id      [fleetticket.IDSize]byte
		expires time.Time
		now     time.Time
		want    replayResult
	}{
		{a, t0.Add(time.Minute), t0, replayNew},
		{a, t0.Add(time.Minute), t0.Add(30 * time.Second), replaySeen},
		{b, t0.Add(5 * time.Minute), t0, replayNew},
		// Full, and both live: no room.
		{d, t0.Add(time.Minute), t0, replayFull},
		// a is held a minute past its expiry, for a clock stepped back.
		{a, t0.Add(time.Minute), t0.Add(time.Minute + 59*time.Second), replaySeen},
		{d, t0.Add(5 * time.Minute), t0.Add(time.Minute + 59*time.Second), replayFull},
		// Past a's hold: a goes, d comes in.
		{d, t0.Add(5 * time.Minute), t0.Add(2 * time.Minute), replayNew},
		{b, t0.Add(5 * time.Minute), t0.Add(2 * time.Minute), replaySeen},
	}
	for i, st := range steps {
		if got := c.take(st.id, st.expires, st.now); got != st.want {
			t.Fatalf("step %d: take = %d, want %d", i, got, st.want)
		}
	}
	if len(c.held) != 2 {
		t.Fatalf("held %d ids, want 2", len(c.held))
	}
}

// A ticket opens only the routes in fleetTicketRoutes. On every other route
// of a remote cell (customer admin routes, reads, peer routes, data routes)
// a good ticket for that exact request is refused before the handler runs
// (whose nil service would panic): 403 sent directly, 401 over the link or
// from any node, or D5's 421 first on a sandbox route.
func TestFleetTicketRefusedOnEveryOtherRoute(t *testing.T) {
	key := ticketKey(1)
	s := NewServer(discardLogger(), nil, nil, nil, remoteCellConfig(key), "pat-token", nil)
	refused := map[int]int{}
	routes := registeredRoutes(t, s)
	mux := http.NewServeMux()
	for pattern, h := range routes {
		mux.Handle(pattern, h)
	}
	for pattern := range routes {
		if _, ok := fleetTicketRoutes[pattern]; ok || isPublicRoute(pattern) {
			continue
		}
		for _, peer := range []*tls.ConnectionState{nil, peerTLSRole("gw-1", controlplane.NodeRoleIngress), peerTLSRole("w-1", controlplane.NodeRoleWorker)} {
			for _, req := range sampleRequests(pattern) {
				if _, matched := mux.Handler(req); matched != pattern {
					// The Runloop samples cover every pattern of its
					// facade; each is walked under its own.
					continue
				}
				req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, req, "", "node.drain")))
				req.TLS = peer
				if peer != nil {
					req.Header.Set(cluster.HeaderForwarded, "1")
				}
				rec := serveReq(mux, req)
				want := http.StatusForbidden
				if peer != nil {
					want = http.StatusUnauthorized
				}
				if rec.Code != want && rec.Code != http.StatusMisdirectedRequest {
					t.Errorf("%s %s (peer %v): %d %s, want %d or 421", req.Method, req.URL, peer != nil, rec.Code, rec.Body.String(), want)
				}
				refused[rec.Code]++
			}
		}
	}
	if refused[http.StatusForbidden] < 50 || refused[http.StatusUnauthorized] < 100 || refused[http.StatusMisdirectedRequest] < 100 {
		t.Fatalf("refusals by status %v: the walk is broken", refused)
	}
}

// Where tickets are off nothing changes: a single node, a flat cluster's
// server, a remote-mode worker, a remote cell with no key, and a flat
// server with a key set (config refuses that; the server ignores it) have
// no ticket check. A ticket there is an unrecognised bearer, the 401 any
// stranger gets, and the routes a remote cell gives to Aerol stay the
// customer's admin's.
func TestFleetTicketOffChangesNothing(t *testing.T) {
	key := ticketKey(1)
	flatWithKey := config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, FleetCellID: ticketCell,
		FleetTicketKeys: []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}}
	set, _, ordinary := opTokens(t)
	for name, cfg := range map[string]config.Config{
		"single node":             {},
		"flat server":             {EnableCluster: true, NodeRole: config.NodeRoleServer},
		"flat server with a key":  flatWithKey,
		"remote-mode worker":      remoteNode(config.NodeRoleWorker),
		"remote cell with no key": remoteCellConfig(),
	} {
		t.Run(name, func(t *testing.T) {
			s := opNode(set, cfg, nil)
			if hasTicketLink(s) {
				t.Fatal("a ticket check where tickets are off")
			}
			h, calls := ticketProbe(s)
			req := newTicketRequest(http.MethodPost, "/v1/cluster/upgrade/stop", "")
			req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, req, "", "rollout.stop")))
			before := authCounter(authFailures, authKindUnknown, "rejected")
			if rec := serveReq(h, req); rec.Code != http.StatusUnauthorized || rec.Body.String() != `{"error":"unauthorized"}`+"\n" ||
				authCounter(authFailures, authKindUnknown, "rejected")-before != 1 {
				t.Fatalf("a ticket: %d %q", rec.Code, rec.Body.String())
			}
			// The customer's admin keeps rollouts and the leader anywhere
			// but a remote cell.
			req = newTicketRequest(http.MethodPost, "/v1/cluster/upgrade/stop", "")
			req.Header.Set("Authorization", "Bearer "+ordinary)
			rec := serveReq(h, req)
			if s.remoteCell {
				if rec.Code != http.StatusForbidden {
					t.Fatalf("a customer admin on a remote cell's rollout: %d", rec.Code)
				}
				return
			}
			if rec.Code != http.StatusAccepted || len(calls()) != 1 {
				t.Fatalf("a customer admin on a rollout route: %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// On a remote cell, rollouts and the leader are Aerol's: a ticket, the
// cell's PAT, a server of the cell, and the operator's own token pass; the
// customer's admin tokens, and any other node, get a 403 counted as
// aerol_only. Node care stays open to the customer's admin. On a flat
// server nothing is Aerol's.
func TestAerolOnlyOnARemoteCell(t *testing.T) {
	key := ticketKey(1)
	set, operator, ordinary := opTokens(t)
	cell := opNode(set, remoteCellConfig(key), nil)
	flat := opNode(set, config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, nil)
	type caller struct {
		name   string
		bearer string
		peer   *tls.ConnectionState
	}
	callers := []caller{
		{"PAT", "pat-token", nil},
		{"PAT from a server", "pat-token", peerTLSRole("s-2", controlplane.NodeRoleServer)},
		{"PAT from a worker", "pat-token", peerTLSRole("w-1", controlplane.NodeRoleWorker)},
		{"operator token", operator, nil},
		{"customer admin token", ordinary, nil},
		{"ticket", "", nil},
	}
	for pattern, action := range fleetTicketRoutes {
		row, _ := routetable.Lookup(routetable.API, pattern)
		method, path, _ := strings.Cut(pattern, " ")
		target := strings.NewReplacer("{id}", "w-1", "{sha256}", strings.Repeat("ab", 32)).Replace(path)
		for _, srv := range []*Server{cell, flat} {
			h, _ := ticketProbe(srv)
			for _, c := range callers {
				req := newTicketRequest(method, target, "")
				bearer := c.bearer
				if bearer == "" {
					if srv == flat {
						continue
					}
					tk := ticketFor(t, req, "", action)
					tk.BodySHA256 = sha256.Sum256(nil)
					if row.BodyInPath {
						copy(tk.BodySHA256[:], bytes.Repeat([]byte{0xab}, 32))
					}
					bearer = bearerOf(t, key, tk)
				}
				req.Header.Set("Authorization", "Bearer "+bearer)
				req.TLS = c.peer
				refused := srv == cell && row.AerolOnRemoteCell && (c.name == "customer admin token" || c.name == "PAT from a worker")
				before := authCounter(authFailures, "token", "aerol_only") + authCounter(authFailures, "operator", "aerol_only")
				rec := serveReq(h, req)
				switch {
				case refused:
					after := authCounter(authFailures, "token", "aerol_only") + authCounter(authFailures, "operator", "aerol_only")
					if rec.Code != http.StatusForbidden || after-before != 1 || !strings.Contains(rec.Body.String(), "Aerol") {
						t.Errorf("%s by %s on the cell: %d %s, want 403 aerol_only", pattern, c.name, rec.Code, rec.Body.String())
					}
				case c.name == "PAT from a worker":
					// A worker's certificate holds no fleet power anywhere.
					if rec.Code != http.StatusForbidden {
						t.Errorf("%s by %s: %d", pattern, c.name, rec.Code)
					}
				default:
					if rec.Code != http.StatusAccepted {
						t.Errorf("%s by %s (cell %v): %d %s", pattern, c.name, srv == cell, rec.Code, rec.Body.String())
					}
				}
			}
		}
	}
}

// The managed provider's callers (PrincipalControlPlane) hold viewer or
// runner and never fleet.admin, so no ticket route takes one, on a remote
// cell or anywhere else, and an admin identity from the provider is
// refused outright.
func TestControlPlaneCallerRefusedOnTicketRoutes(t *testing.T) {
	key := ticketKey(1)
	managed := managedValidator{
		"managed-runner": {ExternalID: "u1", OwnerRef: "acct-1", Role: controlplane.RoleRunner},
		"managed-viewer": {ExternalID: "u2", OwnerRef: "acct-1", Role: controlplane.RoleViewer},
		"managed-admin":  {ExternalID: "u3", OwnerRef: "acct-1", Role: controlplane.RoleAdmin},
	}
	for name, cfg := range map[string]config.Config{
		"remote cell": remoteCellConfig(key),
		"flat server": {EnableCluster: true, NodeRole: config.NodeRoleServer},
		"single node": {},
	} {
		s := NewServer(discardLogger(), nil, nil, nil, cfg, "pat-token", managed)
		h, calls := ticketProbe(s)
		for pattern := range fleetTicketRoutes {
			method, path, _ := strings.Cut(pattern, " ")
			target := strings.NewReplacer("{id}", "w-1", "{sha256}", strings.Repeat("ab", 32)).Replace(path)
			for bearer := range managed {
				req := newTicketRequest(method, target, "")
				req.Header.Set("Authorization", "Bearer "+bearer)
				rec := serveReq(h, req)
				if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
					t.Errorf("%s: %s by %s: %d", name, pattern, bearer, rec.Code)
				}
			}
		}
		if len(calls()) != 0 {
			t.Fatalf("%s: a managed caller reached a ticket route", name)
		}
	}
}

// Each ticket call writes one api record through today's audit path: the
// ticket id and the person as the caller, the route and target, and the
// action and why. A ticket refused for its request is a denied record
// naming the ticket; a ticket that is no good is an auth_denied record.
func TestFleetTicketAuditRecord(t *testing.T) {
	key := ticketKey(1)
	st := storeWith(t, "ft-audit")
	svc := service.New(config.Config{}, discardLogger(), st, nil, nil, nil, nil, nil, nil)
	sink := &recSink{}
	svc.UseAuditSinkForTest(sink)
	s := NewServer(discardLogger(), svc, nil, nil, remoteCellConfig(key), "pat-token", nil)
	h, _ := ticketProbe(s)

	req := newTicketRequest(http.MethodPost, "/v1/cluster/nodes/w-1/drain", "")
	tk := ticketFor(t, req, "", "node.drain")
	req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, tk))
	if rec := serveReq(h, req); rec.Code != http.StatusAccepted {
		t.Fatalf("drain: %d %s", rec.Code, rec.Body.String())
	}
	recs := sink.waitRecords(t, 1)
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1", len(recs))
	}
	ev := recs[0]
	if ev.Kind != auditlog.KindAPI || ev.Caller == nil || ev.Caller.Kind != "fleet_ticket" || ev.Caller.ID != "fleet_ticket:"+tk.IDString() ||
		ev.Caller.Name != tk.Actor || ev.Reason != "fleet_ticket action=node.drain: "+tk.Reason ||
		ev.Request == nil || ev.Request.Route != "/v1/cluster/nodes/{id}/drain" || ev.Request.Status != http.StatusAccepted {
		t.Fatalf("record = %+v caller %+v request %+v", ev, ev.Caller, ev.Request)
	}

	sink.reset()
	req = newTicketRequest(http.MethodPost, "/v1/cluster/nodes/w-1/drain", `{"x":1}`)
	tk = ticketFor(t, req, "", "node.drain")
	req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, tk))
	if rec := serveReq(h, req); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong body: %d", rec.Code)
	}
	recs = sink.waitRecords(t, 1)
	if len(recs) != 1 || recs[0].Result != auditlog.APIResultDenied || recs[0].Caller == nil || recs[0].Caller.ID != "fleet_ticket:"+tk.IDString() {
		t.Fatalf("denied record = %+v", recs)
	}

	sink.reset()
	req = newTicketRequest(http.MethodPost, "/v1/cluster/nodes/w-1/drain", "")
	tk = ticketFor(t, req, "", "node.drain")
	tk.Cell = "use1-other-1"
	req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, tk))
	if rec := serveReq(h, req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("another cell: %d", rec.Code)
	}
	recs = sink.waitRecords(t, 1)
	if len(recs) != 1 || recs[0].Kind != auditlog.KindAuthDenied || recs[0].Reason != "wrong_cell" {
		t.Fatalf("auth_denied record = %+v", recs)
	}
}

// Aerol's action log (Phase 4 g) hook gets each ticket call once, after
// the handler, with its status, whatever the api record policy; no other
// caller and no refused ticket reaches it, and where tickets are off it is
// not installed.
func TestFleetTicketActionLogHook(t *testing.T) {
	key := ticketKey(1)
	var mu sync.Mutex
	var got []FleetTicketAction
	hook := WithFleetTicketActionLog(func(_ context.Context, a FleetTicketAction) {
		mu.Lock()
		got = append(got, a)
		mu.Unlock()
	})
	s := NewServer(discardLogger(), nil, nil, nil, remoteCellConfig(key), "pat-token", nil, hook)
	h, _ := ticketProbe(s)
	req := newTicketRequest(http.MethodPost, "/v1/cluster/upgrade?driver=fleet", "")
	tk := ticketFor(t, req, "", "rollout.start")
	req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, tk))
	if rec := serveReq(h, req); rec.Code != http.StatusAccepted {
		t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
	}
	for _, other := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer pat-token") },
		func(r *http.Request) {
			bad := ticketFor(t, r, "", "rollout.stop")
			bad.Cell = "use1-other-1"
			r.Header.Set("Authorization", "Bearer "+bearerOf(t, key, bad))
		},
	} {
		r := newTicketRequest(http.MethodPost, "/v1/cluster/upgrade/stop", "")
		other(r)
		serveReq(h, r)
	}
	want := FleetTicketAction{Ticket: controlplane.FleetTicketCall{ID: tk.IDString(), Action: "rollout.start", Actor: tk.Actor, Reason: tk.Reason},
		Method: http.MethodPost, Route: "POST /v1/cluster/upgrade", Path: "/v1/cluster/upgrade?driver=fleet", Status: http.StatusAccepted}
	want.Ticket.KeyID, _ = signing.KeyID(key.Public())
	if len(got) != 1 || got[0] != want {
		t.Fatalf("action log = %+v, want %+v", got, want)
	}
	if flat := NewServer(discardLogger(), nil, nil, nil, config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, "pat-token", nil, hook); flat.audit != nil {
		t.Fatal("the action log hook is installed where tickets are off")
	}
}

// A region key set the server cannot use (config checks each key, so only
// a bug gets here) leaves the check in place with no key: every ticket is
// refused, none falls through to another authenticator.
func TestFleetTicketUnusableKeysRefuseAll(t *testing.T) {
	cfg := remoteCellConfig(ticketKey(1))
	cfg.FleetTicketKeys = []ed25519.PublicKey{ed25519.PublicKey("short")}
	s := NewServer(discardLogger(), nil, nil, nil, cfg, "pat-token", nil)
	h, _ := ticketProbe(s)
	req := newTicketRequest(http.MethodPost, "/v1/cluster/upgrade/stop", "")
	req.Header.Set("Authorization", "Bearer "+bearerOf(t, ticketKey(1), ticketFor(t, req, "", "rollout.stop")))
	before := authCounter(authFailures, "fleet_ticket", "unknown_key")
	if rec := serveReq(h, req); rec.Code != http.StatusUnauthorized || authCounter(authFailures, "fleet_ticket", "unknown_key")-before != 1 {
		t.Fatalf("a ticket with unusable keys: %d %s", rec.Code, rec.Body.String())
	}
}

func TestTicketRefusalMessages(t *testing.T) {
	for _, reason := range []string{"not_direct", "malformed", "unknown_key", "bad_signature", "expired", "not_yet_valid", "too_long",
		"wrong_cell", "replay", "wrong_route", "wrong_action", "wrong_request", "wrong_body", "body_too_large", "body_unreadable", "replay_cache_full", "no_leader", "not_leader"} {
		e := &fleetTicketRefusal{reason: reason}
		if m := e.message(); m == "fleet ticket refused" || !strings.HasPrefix(m, "fleet ticket refused: ") {
			t.Errorf("%s: message %q", reason, m)
		}
		if e.Error() != "fleet ticket refused: "+reason {
			t.Errorf("%s: Error() = %q", reason, e.Error())
		}
	}
	if (&fleetTicketRefusal{reason: "new"}).message() != "fleet ticket refused" {
		t.Fatal("an unknown reason gets a text")
	}
}

// cellCluster is one server's view of a three-server cell: who leads, the
// gossip index, and a forward the test serves on the leader's handler as
// the cluster's node-pinned mTLS forward would (the sending server's
// certificate, the forward marker, Authorization and the body as sent).
type cellCluster struct {
	*cluster.Noop
	leader  *string
	members map[string]cluster.Member
	forward func(self string, target cluster.Endpoint, w http.ResponseWriter, r *http.Request)
}

func (c cellCluster) Leader() string { return *c.leader }

func (c cellCluster) LookupMember(id string) (cluster.Member, bool) {
	m, ok := c.members[id]
	return m, ok
}

func (c cellCluster) ForwardHTTP(target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
	c.forward(c.SelfNodeID(), target, w, r)
}

// The forward path: only the leader takes a ticket. A follower checks it,
// takes nothing and forwards it, so the forward is never a replay, and the
// same ticket sent to two servers, or to a follower and the leader, is
// taken once. A cell with no leader, a leader the follower cannot reach,
// and a forward that lands after the leader moved are 503s that spend
// nothing. A ticket the follower refuses is never forwarded.
func TestFleetTicketForwardPath(t *testing.T) {
	key := ticketKey(1)
	cfg := remoteCellConfig(key)
	leader := "srv-l"
	members := map[string]cluster.Member{}
	for _, id := range []string{"srv-l", "srv-a", "srv-b"} {
		members[id] = cluster.Member{NodeID: id, Alive: true, InternalURL: "https://" + id + ":7001"}
	}
	servers := map[string]*Server{}
	handlers := map[string]http.Handler{}
	ran := map[string]func() []probeCall{}
	var forwards []string
	forward := func(self string, target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
		forwards = append(forwards, self+">"+target.NodeID)
		fwd := r.Clone(r.Context())
		fwd.TLS = peerTLSRole(self, controlplane.NodeRoleServer)
		fwd.Header.Set(cluster.HeaderForwarded, "1")
		fwd.RemoteAddr = "10.0.0.2:7001"
		handlers[target.NodeID].ServeHTTP(w, fwd)
	}
	for id := range members {
		svc := service.New(cfg, discardLogger(), nil, nil, nil, nil, nil, nil, nil)
		svc.AttachCluster(cellCluster{Noop: cluster.NewNoop(id, "", ""), leader: &leader, members: members, forward: forward})
		servers[id] = NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil)
		handlers[id], ran[id] = ticketProbe(servers[id])
	}
	const drain = "/v1/cluster/nodes/w-1/drain"
	body := `{"grace_seconds":600}`
	ticket := func() string {
		req := newTicketRequest(http.MethodPost, drain, body)
		return bearerOf(t, key, ticketFor(t, req, body, "node.drain"))
	}
	send := func(to, bearer, sentBody string) *httptest.ResponseRecorder {
		req := newTicketRequest(http.MethodPost, drain, sentBody)
		req.Header.Set("Authorization", "Bearer "+bearer)
		return serveReq(handlers[to], req)
	}
	taken := func() int { return len(ran["srv-l"]()) }

	// A follower forwards; the leader takes it once and gets the body.
	first := ticket()
	before := authCounter(authRequests, string(controlplane.PrincipalFleetTicket), originPeer)
	if rec := send("srv-a", first, body); rec.Code != http.StatusAccepted || taken() != 1 || ran["srv-l"]()[0].body != body {
		t.Fatalf("a ticket on a follower: %d %s, leader ran %d", rec.Code, rec.Body.String(), taken())
	}
	if len(ran["srv-a"]()) != 0 || authCounter(authRequests, string(controlplane.PrincipalFleetTicket), originPeer)-before != 1 {
		t.Fatal("the follower ran the call, or the take was not counted once on the leader")
	}
	// The same ticket to another follower, the same follower, and the
	// leader: each reaches the one record and is refused.
	replays := authCounter(authFailures, "fleet_ticket", "replay")
	for _, to := range []string{"srv-b", "srv-a", "srv-l"} {
		if rec := send(to, first, body); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "already used") {
			t.Fatalf("the same ticket again on %s: %d %s", to, rec.Code, rec.Body.String())
		}
	}
	if authCounter(authFailures, "fleet_ticket", "replay")-replays != 3 || taken() != 1 {
		t.Fatalf("replays counted %d, leader ran %d", authCounter(authFailures, "fleet_ticket", "replay")-replays, taken())
	}
	// Taken on the leader first, then sent to a follower: refused too.
	direct := ticket()
	if rec := send("srv-l", direct, body); rec.Code != http.StatusAccepted {
		t.Fatalf("a ticket on the leader: %d", rec.Code)
	}
	if rec := send("srv-b", direct, body); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the leader's ticket on a follower: %d", rec.Code)
	}

	// A follower refuses a ticket for another call itself; nothing goes
	// to the leader.
	sent := len(forwards)
	if rec := send("srv-a", ticket(), `{"grace_seconds":0}`); rec.Code != http.StatusForbidden || len(forwards) != sent {
		t.Fatalf("a wrong body on a follower: %d, forwards %d", rec.Code, len(forwards)-sent)
	}

	// No leader, or a leader the follower cannot reach: 503, and the same
	// ticket works once the leader is back.
	later := ticket()
	leader = ""
	if rec := send("srv-a", later, body); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("no leader: %d %v", rec.Code, rec.Header())
	}
	leader = "srv-gone"
	if rec := send("srv-a", later, body); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "cannot be reached") {
		t.Fatalf("an unknown leader: %d %s", rec.Code, rec.Body.String())
	}
	leader = "srv-l"
	members["srv-l"] = cluster.Member{NodeID: "srv-l", Alive: false, InternalURL: "https://srv-l:7001"}
	if rec := send("srv-a", later, body); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a dead leader: %d", rec.Code)
	}
	members["srv-l"] = cluster.Member{NodeID: "srv-l", Alive: true, InternalURL: "https://srv-l:7001"}
	if rec := send("srv-a", later, body); rec.Code != http.StatusAccepted {
		t.Fatalf("the same ticket once the leader is back: %d %s", rec.Code, rec.Body.String())
	}

	// A forward that lands on a server that no longer leads: one hop only,
	// a 503, and the ticket is not spent.
	moved := ticket()
	fwd := newTicketRequest(http.MethodPost, drain, body)
	fwd.Header.Set("Authorization", "Bearer "+moved)
	fwd.TLS = peerTLSRole("srv-a", controlplane.NodeRoleServer)
	fwd.Header.Set(cluster.HeaderForwarded, "1")
	sent = len(forwards)
	if rec := serveReq(handlers["srv-b"], fwd); rec.Code != http.StatusServiceUnavailable || len(forwards) != sent ||
		!strings.Contains(rec.Body.String(), "leader changed") {
		t.Fatalf("a forward on a follower: %d %s", rec.Code, rec.Body.String())
	}
	if rec := send("srv-b", moved, body); rec.Code != http.StatusAccepted {
		t.Fatalf("the same ticket after the moved forward: %d", rec.Code)
	}

	// A release file streams through the forward untouched.
	file := bytes.Repeat([]byte("release "), 300_000)
	sum := sha256.Sum256(file)
	up := newTicketRequest(http.MethodPut, "/v1/cluster/upgrade/files/"+hex.EncodeToString(sum[:]), string(file))
	up.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, up, string(file), "rollout.upload-file")))
	if rec := serveReq(handlers["srv-b"], up); rec.Code != http.StatusAccepted {
		t.Fatalf("an upload on a follower: %d", rec.Code)
	}
	calls := ran["srv-l"]()
	if got := calls[len(calls)-1].body; len(got) != len(file) {
		t.Fatalf("the leader read %d bytes of the upload, want %d", len(got), len(file))
	}
}

// A server built without the forward (no path sets it) answers a
// follower's ticket with the no-leader 503 rather than an empty answer.
func TestFleetTicketToLeaderWithoutForward(t *testing.T) {
	key := ticketKey(1)
	s := NewServer(discardLogger(), nil, nil, nil, remoteCellConfig(key), "pat-token", nil)
	setTicketAuth(t, s, func(a *fleetTicketAuthenticator) { a.leader = func() (bool, bool) { return false, true } })
	s.ticketToLeader = nil
	h, calls := ticketProbe(s)
	req := newTicketRequest(http.MethodPost, "/v1/cluster/upgrade/stop", "")
	req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, req, "", "rollout.stop")))
	if rec := serveReq(h, req); rec.Code != http.StatusServiceUnavailable || len(calls()) != 0 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	// A server with no cluster at all has no leader to send to either.
	rec := httptest.NewRecorder()
	s.forwardTicketToLeader(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no cluster: %d", rec.Code)
	}
}

// membersOnly is a cluster client with no gossip index: Client's methods
// only, so memberByID walks Members.
type membersOnly struct{ cluster.Client }

func TestMemberByID(t *testing.T) {
	noop := cluster.NewNoop("srv-1", "https://srv-1", "")
	for _, tc := range []struct {
		name string
		c    cluster.Client
		id   string
		want bool
	}{
		{"index, found", noop, "srv-1", true},
		{"index, missing", noop, "srv-2", false},
		{"members, found", membersOnly{noop}, "srv-1", true},
		{"members, missing", membersOnly{noop}, "srv-2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, ok := memberByID(tc.c, tc.id)
			if ok != tc.want || ok && m.NodeID != tc.id {
				t.Fatalf("memberByID(%q) = %+v, %v", tc.id, m, ok)
			}
		})
	}
}

// serveAudit with no hook serves the handler, and with no handler too
// writes nothing.
func TestServeAuditWithoutHook(t *testing.T) {
	ran := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { ran = true; w.WriteHeader(http.StatusAccepted) })
	rec := httptest.NewRecorder()
	serveAudit(nil, rec, httptest.NewRequest(http.MethodPost, "/", nil), apihttp.RouteCall{}, next)
	if !ran || rec.Code != http.StatusAccepted {
		t.Fatalf("no hook: ran %v, %d", ran, rec.Code)
	}
	rec = httptest.NewRecorder()
	serveAudit(nil, rec, httptest.NewRequest(http.MethodPost, "/", nil), apihttp.RouteCall{}, nil)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("no hook, no handler: %d %q", rec.Code, rec.Body.String())
	}
}
