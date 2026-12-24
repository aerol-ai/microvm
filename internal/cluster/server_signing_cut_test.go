package cluster

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// cutDialClient is base with a dialer that sends the link address of each
// node in addrs to that address, and refuses every other dial before a
// byte leaves (a cut). The pinned server clients clone its transport, so
// they dial the same way.
func cutDialClient(base *http.Client, addrs map[string]string) *http.Client {
	tr := base.Transport.(*http.Transport).Clone()
	var d net.Dialer
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		for id, to := range addrs {
			if strings.HasPrefix(host, hex.EncodeToString([]byte(id))) {
				return d.DialContext(ctx, network, to)
			}
		}
		return nil, dialRefused()
	}
	return &http.Client{Transport: tr}
}

// The four calls a node makes only to a server that proves its role
// (doServerJSON: sandbox token, identity token, guest release nonce and
// release) answer a cut like every other call to the cell: a remote-mode
// call that got to no cell node is ErrOrchestratorUnreachable, so a
// sandbox token minted in a cut answers 503 orchestrator_unreachable and
// not a 400. A call that got to a cell node, and a flat cluster, keep the
// old error.
func TestServerCallsInACut(t *testing.T) {
	ca, base := tokenForwardCA(t)
	busy := tokenForwardServer(t, ca, "orch-2", JoinRoleServer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	busyAddr := strings.TrimPrefix(busy.URL, "https://")
	remote := func(client *http.Client, servers ...string) *Agent {
		a := remoteCallAgent(nil, servers...)
		a.internalClient = client
		return a
	}
	refusing := cutDialClient(base, nil)
	calls := []struct {
		name string
		call func(*Agent) error
	}{
		{"SignSandboxToken", func(a *Agent) error {
			_, err := a.SignSandboxToken(context.Background(), SandboxTokenSignRequest{Claims: json.RawMessage(`{}`)})
			return err
		}},
		{"SignIdentityToken", func(a *Agent) error {
			_, err := a.SignIdentityToken(context.Background(), IdentityTokenSignRequest{SandboxID: "sb-1"})
			return err
		}},
		{"GuestReleaseNonce", func(a *Agent) error {
			_, err := a.GuestReleaseNonce(context.Background(), GuestReleaseNonceRequest{SandboxID: "sb-1"})
			return err
		}},
		{"ReleaseGuestToken", func(a *Agent) error {
			_, err := a.ReleaseGuestToken(context.Background(), GuestReleaseRequest{SandboxID: "sb-1"})
			return err
		}},
	}
	cases := []struct {
		name            string
		agent           *Agent
		wantUnreachable bool
		wantDial        bool
	}{
		{name: "remote gateway with no cell node in view", agent: remote(refusing), wantUnreachable: true},
		{name: "remote: every dial refused before a byte left", agent: remote(refusing, "orch-1", "orch-2"), wantUnreachable: true, wantDial: true},
		{name: "remote: a cell node answered 503", agent: remote(cutDialClient(base, map[string]string{"orch-2": busyAddr}), "orch-1", "orch-2")},
		{name: "flat cluster with no server in view", agent: signingAgent(refusing)},
		{name: "flat cluster: every dial refused", agent: signingAgent(refusing,
			Member{NodeID: "srv-1", InternalURL: "https://srv-1.invalid:7443", Alive: true, Role: config.NodeRoleServer})},
	}
	for _, tc := range cases {
		for _, c := range calls {
			err := c.call(tc.agent)
			if err == nil {
				t.Fatalf("%s: %s succeeded in a cut", tc.name, c.name)
			}
			if got := errors.Is(err, ErrOrchestratorUnreachable); got != tc.wantUnreachable {
				t.Errorf("%s: %s: errors.Is(%v, ErrOrchestratorUnreachable) = %v, want %v", tc.name, c.name, err, got, tc.wantUnreachable)
			}
			// The dial error stays in the chain, so a caller that checks
			// for a peer that was never reached still sees it.
			if tc.wantDial && !neverReachedPeer(err) {
				t.Errorf("%s: %s: %v lost the dial error", tc.name, c.name, err)
			}
		}
	}
}
