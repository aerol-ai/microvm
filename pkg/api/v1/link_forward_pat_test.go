package v1

import (
	"context"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// TestFleetForwardToALinkNodeCarriesNoPAT is the regression test for BYOC
// M1 review r3 (the rest of N2): the template fan-out and the cluster list
// sweep copied the caller's own Authorization to every peer. For the
// operator PAT (or a peer node's) that put the cell's fleet admin
// credential on a node in the customer's network. To a link address the
// forward now carries no PAT, and this node's certificate speaks for it;
// a customer's own token still follows, and a flat peer still gets the PAT.
func TestFleetForwardToALinkNodeCarriesNoPAT(t *testing.T) {
	type seen struct{ auth, apiKey, caller string }
	got := make(chan seen, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.Header.Get("Authorization"), r.Header.Get("X-API-KEY"), r.Header.Get(cluster.HeaderCaller)}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	// Every host dials the test server, as the link's dial hook would.
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}}
	c := &membersStubCluster{Noop: cluster.NewNoop("orch-1", "http://orch-1", ""), internalClient: client}
	linkNode := cluster.Member{NodeID: "w-1", InternalURL: "http://" + hex.EncodeToString([]byte("w-1")) + ".link.invalid:443"}
	flatNode := cluster.Member{NodeID: "w-2", InternalURL: "http://10.0.0.7:7002"}
	const pat = "Bearer cell-pat-SECRET"
	user := controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok-1"}}

	sends := map[string]func(*http.Request, cluster.Member){
		"template": func(parent *http.Request, m cluster.Member) {
			_, _, _, _ = templatePeerRequest(c, parent, nil, m)
		},
		"cluster list": func(parent *http.Request, m cluster.Member) {
			_, _ = clusterListFromPeer[string](parent, c, m, "X-Test-Forwarded")
		},
	}
	for name, send := range sends {
		for _, tc := range []struct {
			who    string
			access controlplane.Access
			to     cluster.Member
			want   seen
		}{
			{"operator to a link node", controlplane.OperatorAccess(), linkNode, seen{caller: cluster.CallerNode}},
			{"peer node to a link node", controlplane.NodeAccess("orch-2", "server"), linkNode, seen{caller: cluster.CallerNode}},
			{"operator to a flat node", controlplane.OperatorAccess(), flatNode, seen{auth: pat}},
			{"customer token to a link node", user, linkNode, seen{auth: pat}},
		} {
			parent := httptest.NewRequest(http.MethodGet, "/v1/templates", nil)
			parent.Header.Set("Authorization", pat)
			parent = parent.WithContext(controlplane.ContextWithAccess(parent.Context(), tc.access))
			send(parent, tc.to)
			if s := <-got; s != tc.want {
				t.Errorf("%s, %s: peer saw %+v, want %+v", name, tc.who, s, tc.want)
			}
		}
	}
}
