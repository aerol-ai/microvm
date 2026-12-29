package nodejoin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
)

// sniJoinPort is a join port that shows a certificate ca signed for role
// and keeps the SNI each handshake sent.
type sniJoinPort struct {
	addr string
	mu   sync.Mutex
	sni  []string
}

func startSNIJoinPort(t *testing.T, ca *cluster.ClusterCA, role string) *sniJoinPort {
	t.Helper()
	key, keyPEM, err := cluster.NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ca.SignNodeCert(cluster.NodeCertRequest{PublicKey: key.Public(), NodeID: "srv-1", Role: role})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	p := &sniJoinPort{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			p.mu.Lock()
			p.sni = append(p.sni, hello.ServerName)
			p.mu.Unlock()
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p.addr = srv.Listener.Addr().String()
	return p
}

func (p *sniJoinPort) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.sni...)
}

// TestJoinClientsSendTheJoinHost: the join port's clients send the join
// URL's host name as SNI, so a router that fronts many cells' join ports
// can pick the cell, and still check the port as a cluster server: its CA,
// and, by certificate, its role. A join URL with an IP sends the cluster
// name, as before.
func TestJoinClientsSendTheJoinHost(t *testing.T) {
	ca, other := testExternalCA(t), testExternalCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate())
	key, keyPEM, err := cluster.NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ca.SignNodeCert(cluster.NodeCertRequest{PublicKey: key.Public(), NodeID: "pod-w1", Role: cluster.JoinRoleWorker})
	if err != nil {
		t.Fatal(err)
	}
	pod, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	byCert := func(joinURL string, pins *config.CAPinsFile) *http.Client {
		return certClient(pool, pod, pins, joinURL, false)
	}
	byToken := func(joinURL string, _ *config.CAPinsFile) *http.Client { return pinnedClient(pool, joinURL, false) }
	pinsFor := func(orch string) *config.CAPinsFile {
		return &config.CAPinsFile{Orchestrator: []string{orch}, DataPlane: []string{cluster.CACertHash(other.Certificate())}}
	}
	const name = "join.cell-a.example"

	for _, tc := range []struct {
		test    string
		client  func(joinURL string, pins *config.CAPinsFile) *http.Client
		pins    *config.CAPinsFile
		joinURL string
		signer  *cluster.ClusterCA
		role    string
		wantSNI string
		wantErr func(error) bool // nil for a call that goes through
	}{
		{test: "by certificate, a name", client: byCert, joinURL: "https://" + name + ":7003",
			signer: ca, role: cluster.JoinRoleServer, wantSNI: name},
		{test: "by certificate, an IP", client: byCert, joinURL: "https://10.0.0.7:7003",
			signer: ca, role: cluster.JoinRoleServer, wantSNI: clusterNodeName},
		{test: "by certificate, a name, a worker answers", client: byCert, joinURL: "https://" + name + ":7003",
			signer: ca, role: cluster.JoinRoleWorker, wantSNI: name,
			wantErr: func(err error) bool { return errors.Is(err, cluster.ErrPeerCertNotServer) }},
		{test: "by certificate, a name, another CA", client: byCert, joinURL: "https://" + name + ":7003",
			signer: other, role: cluster.JoinRoleServer, wantSNI: name,
			wantErr: func(err error) bool { var u x509.UnknownAuthorityError; return errors.As(err, &u) }},
		{test: "by certificate, a name, pins name the port's CA", client: byCert, pins: pinsFor(cluster.CACertHash(ca.Certificate())),
			joinURL: "https://" + name + ":7003", signer: ca, role: cluster.JoinRoleServer, wantSNI: name},
		{test: "by certificate, a name, pins name another CA", client: byCert, pins: pinsFor(cluster.CACertHash(other.Certificate())),
			joinURL: "https://" + name + ":7003", signer: ca, role: cluster.JoinRoleServer, wantSNI: name,
			wantErr: func(err error) bool { return errors.Is(err, cluster.ErrCAPinRefused) }},
		{test: "by token, a name", client: byToken, joinURL: "https://" + name + ":7003",
			signer: ca, role: cluster.JoinRoleServer, wantSNI: name},
		{test: "by token, an IP", client: byToken, joinURL: "https://[fd00::7]:7003",
			signer: ca, role: cluster.JoinRoleServer, wantSNI: clusterNodeName},
		{test: "by token, a name, another CA", client: byToken, joinURL: "https://" + name + ":7003",
			signer: other, role: cluster.JoinRoleServer, wantSNI: name,
			wantErr: func(err error) bool { var u x509.UnknownAuthorityError; return errors.As(err, &u) }},
	} {
		t.Run(tc.test, func(t *testing.T) {
			port := startSNIJoinPort(t, tc.signer, tc.role)
			client := tc.client(tc.joinURL, tc.pins)
			// The join URL names no real host: every dial goes to the port.
			client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, port.addr)
			}
			resp, err := client.Get(tc.joinURL + "/")
			if err == nil {
				_ = resp.Body.Close()
			}
			if got := port.seen(); len(got) != 1 || got[0] != tc.wantSNI {
				t.Errorf("the join port saw SNI %q, want [%q]", got, tc.wantSNI)
			}
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("call: %v", err)
				}
				return
			}
			if err == nil || !tc.wantErr(err) {
				t.Fatalf("call = %v, want a refusal", err)
			}
		})
	}
}

// clusterNodeName is the name every node certificate carries, which a dial
// to an IP sends as SNI.
const clusterNodeName = "aerolvm-cluster-node"

func TestJoinAddr(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://join.cell-a.example:7003", "join.cell-a.example:7003"},
		{"https://10.0.0.7:7003", "10.0.0.7:7003"},
		{"https://[fd00::7]:7003", "[fd00::7]:7003"},
		{"%zz", ""},
	} {
		if got := joinAddr(tc.in); got != tc.want {
			t.Errorf("joinAddr(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
