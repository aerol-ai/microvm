package v1

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// gatewayKeysStub is a server's cluster for the gateway-keys routes: it
// holds rec, answers a write with err (or echoes it), and counts writes.
// flat is a cell that serves no link.
type gatewayKeysStub struct {
	*cluster.Noop
	rec    cluster.GatewayKeys
	err    error
	stale  bool
	flat   bool
	writes int
}

func newGatewayKeysStub() *gatewayKeysStub {
	return &gatewayKeysStub{Noop: cluster.NewNoop("srv-1", "http://srv-1", "")}
}

func (s *gatewayKeysStub) ServesLink() bool { return !s.flat }

func (s *gatewayKeysStub) GatewayKeys() (cluster.GatewayKeys, bool) {
	return s.rec, s.rec.Generation > 0
}

func (s *gatewayKeysStub) WriteGatewayKeys(_ context.Context, k cluster.GatewayKeys) (cluster.GatewayKeys, error) {
	s.writes++
	if s.err != nil {
		return cluster.GatewayKeys{}, s.err
	}
	s.rec = k
	return k, nil
}

func (s *gatewayKeysStub) PlacementViewStale() bool { return s.stale }

// LookupMember makes every certificate's node a live member, so the
// internal routes' mTLS check passes on to the handler.
func (s *gatewayKeysStub) LookupMember(id string) (cluster.Member, bool) {
	return cluster.Member{NodeID: id, Alive: true}, true
}

const gatewayKeysBody = `{"generation":2,"entries":["YQ=="]}`

func postGatewayKeys(h *handlers, id, role, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.clusterInternalGatewayKeysWrite(rr, asRolePeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalGatewayKeysPath, strings.NewReader(body)), id, role))
	return rr
}

// Only a gateway's certificate publishes entries (condition 1): a worker,
// a server and a certificate that names no role are refused before the
// write is read, and nothing reaches the cluster.
func TestGatewayKeysWriteOnlyFromAGateway(t *testing.T) {
	stub := newGatewayKeysStub()
	h := newOwnedRecoveryHandlers(t, stub)
	for _, tc := range []struct {
		id, role string
		want     int
	}{
		{"wkr-1", cluster.JoinRoleWorker, http.StatusForbidden},
		{"srv-2", cluster.JoinRoleServer, http.StatusForbidden},
		{"old-1", "", http.StatusForbidden},
		{"gw-1", cluster.JoinRoleIngress, http.StatusOK},
	} {
		before := stub.writes
		rr := postGatewayKeys(h, tc.id, tc.role, gatewayKeysBody)
		if rr.Code != tc.want {
			t.Fatalf("%s (%q) = %d %s, want %d", tc.id, tc.role, rr.Code, rr.Body.String(), tc.want)
		}
		if tc.want == http.StatusForbidden && stub.writes != before {
			t.Fatalf("%s (%q): a refused caller reached the cluster", tc.id, tc.role)
		}
	}
	if stub.rec.Generation != 2 || len(stub.rec.Entries) != 1 || string(stub.rec.Entries[0]) != "a" {
		t.Fatalf("the gateway's write = %+v", stub.rec)
	}
}

// A flat cluster (no link) refuses a gateway's write before it reaches
// the cluster, the only place op 59 is proposed (WriteGatewayKeys, which
// refuses it again: TestWriteGatewayKeys checks no op 59 reaches the log).
func TestGatewayKeysWriteRefusedInAFlatCluster(t *testing.T) {
	stub := newGatewayKeysStub()
	stub.flat = true
	rr := postGatewayKeys(newOwnedRecoveryHandlers(t, stub), "gw-1", cluster.JoinRoleIngress, gatewayKeysBody)
	if rr.Code != http.StatusNotFound || !strings.Contains(rr.Body.String(), "serves no link") {
		t.Fatalf("a flat cluster = %d %s", rr.Code, rr.Body.String())
	}
	if stub.writes != 0 || stub.rec.Generation != 0 {
		t.Fatalf("a flat cluster took the write: %d writes, %+v", stub.writes, stub.rec)
	}
}

// A refused write keeps its meaning on the wire (PublishGatewayKeys
// restores the sentinels): 404 from a cell with no link, 400 for the wrong
// shape, 409 when a newer generation stands, 503 for what a retry on
// another server may fix.
func TestGatewayKeysWriteStatus(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{cluster.ErrGatewayKeysOff, http.StatusNotFound},
		{fmt.Errorf("%w: no entries", cluster.ErrGatewayKeysInvalid), http.StatusBadRequest},
		{fmt.Errorf("%w: at 5", cluster.ErrGatewayKeysStale), http.StatusConflict},
		{cluster.ErrNotLeader, http.StatusServiceUnavailable},
		{cluster.ErrClusterVersion, http.StatusServiceUnavailable},
		{errors.New("raft: timed out"), http.StatusServiceUnavailable},
	} {
		stub := newGatewayKeysStub()
		stub.err = tc.err
		if rr := postGatewayKeys(newOwnedRecoveryHandlers(t, stub), "gw-1", cluster.JoinRoleIngress, gatewayKeysBody); rr.Code != tc.want {
			t.Errorf("%v = %d, want %d", tc.err, rr.Code, tc.want)
		}
	}
	stub := newGatewayKeysStub()
	if rr := postGatewayKeys(newOwnedRecoveryHandlers(t, stub), "gw-1", cluster.JoinRoleIngress, `{"generation":`); rr.Code != http.StatusBadRequest || stub.writes != 0 {
		t.Fatalf("a malformed body = %d, %d writes", rr.Code, stub.writes)
	}
}

// The feed answers every node from this server's FSM, and 503 from a
// server cut off from the leader, so the node reads the next.
func TestGatewayKeysFeed(t *testing.T) {
	stub := newGatewayKeysStub()
	h := newOwnedRecoveryHandlers(t, stub)
	get := func() *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.clusterInternalGatewayKeys(rr, asRolePeer(httptest.NewRequest(http.MethodGet, cluster.PublicInternalGatewayKeysPath, nil), "wkr-1", cluster.JoinRoleWorker))
		return rr
	}
	var out cluster.GatewayKeys
	if rr := get(); rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &out) != nil || out.Generation != 0 {
		t.Fatalf("no record yet = %d %s", rr.Code, rr.Body.String())
	}
	stub.rec = cluster.GatewayKeys{Generation: 3, Entries: [][]byte{[]byte("k")}}
	if rr := get(); rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &out) != nil || out.Generation != 3 || string(out.Entries[0]) != "k" {
		t.Fatalf("feed = %d %s", rr.Code, rr.Body.String())
	}
	// The approved file's version a reader names: a number, or a 400.
	for q, want := range map[string]int{
		cluster.SignInVersionParam + "=0":   http.StatusOK,
		cluster.SignInVersionParam + "=7":   http.StatusOK,
		cluster.SignInVersionParam + "=x":   http.StatusBadRequest,
		cluster.SignInVersionParam + "=-1":  http.StatusBadRequest,
		cluster.RevokedMarkParam + "=x.y":   http.StatusBadRequest,
		cluster.SignInVersionParam + "=1e3": http.StatusBadRequest,
	} {
		rr := httptest.NewRecorder()
		h.clusterInternalGatewayKeys(rr, asRolePeer(httptest.NewRequest(http.MethodGet, cluster.PublicInternalGatewayKeysPath+"?"+q, nil), "wkr-1", cluster.JoinRoleWorker))
		if rr.Code != want {
			t.Errorf("%s = %d %s, want %d", q, rr.Code, rr.Body.String(), want)
		}
	}
	stub.stale = true
	if rr := get(); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a stale server = %d", rr.Code)
	}
}

// A node with no Raft state answers 503 on both routes: the caller tries
// a server.
func TestGatewayKeysOnANodeWithoutRaft(t *testing.T) {
	h := newOwnedRecoveryHandlers(t, cluster.NewNoop("wkr-1", "http://wkr-1", ""))
	rr := httptest.NewRecorder()
	h.clusterInternalGatewayKeys(rr, asRolePeer(httptest.NewRequest(http.MethodGet, cluster.PublicInternalGatewayKeysPath, nil), "wkr-2", cluster.JoinRoleWorker))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("feed = %d", rr.Code)
	}
	if rr := postGatewayKeys(h, "gw-1", cluster.JoinRoleIngress, gatewayKeysBody); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("write = %d", rr.Code)
	}
}

// Over a real mTLS connection: a gateway certificate this cell's CA signed
// publishes; one another cell's CA signed, with the same node name and
// role, never reaches the handler, and neither do this cell's worker and
// server certificates.
func TestGatewayKeysWriteOverRealMTLS(t *testing.T) {
	newCA := func(name string) (*cluster.ClusterCA, []byte) {
		caPEM, caKeyPEM, err := cluster.GenerateClusterCA(name, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		ca, err := cluster.ParseClusterCA(caPEM, caKeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return ca, caPEM
	}
	cellA, cellAPEM := newCA("cell-a")
	cellB, _ := newCA("cell-b")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cellAPEM)
	nodeCert := func(ca *cluster.ClusterCA, id, role string) *tls.Certificate {
		key, keyPEM, err := cluster.NewNodeKey()
		if err != nil {
			t.Fatal(err)
		}
		certPEM, _, err := ca.SignNodeCert(cluster.NodeCertRequest{PublicKey: &key.PublicKey, NodeID: id, Role: role})
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return &pair
	}
	stub := newGatewayKeysStub()
	ts := httptest.NewUnstartedServer(joinRoutesMux(t, stub, controlplane.NodeAccess("gw-1", controlplane.NodeRoleIngress)))
	ts.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	ts.StartTLS()
	defer ts.Close()
	post := func(cert *tls.Certificate) (int, error) {
		tr := ts.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
		req, err := http.NewRequest(http.MethodPost, ts.URL+cluster.PublicInternalGatewayKeysPath, strings.NewReader(gatewayKeysBody))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	if code, err := post(nodeCert(cellB, "gw-1", cluster.JoinRoleIngress)); err == nil && code != http.StatusForbidden {
		t.Fatalf("another cell's gateway = %d", code)
	}
	for _, c := range []struct{ id, role string }{{"wkr-1", cluster.JoinRoleWorker}, {"srv-2", cluster.JoinRoleServer}} {
		if code, err := post(nodeCert(cellA, c.id, c.role)); err != nil || code != http.StatusForbidden {
			t.Fatalf("this cell's %s = %d %v", c.role, code, err)
		}
	}
	if stub.writes != 0 {
		t.Fatalf("a refused certificate reached the cluster %d times", stub.writes)
	}
	if code, err := post(nodeCert(cellA, "gw-1", cluster.JoinRoleIngress)); err != nil || code != http.StatusOK || stub.writes != 1 {
		t.Fatalf("this cell's gateway = %d %v (%d writes)", code, err, stub.writes)
	}
}

// TestGatewayKeysFeedNotModified (#2104): a read that names the tag of the
// record this server holds gets a 304 with no body; no tag, another
// record's tag, or one that is not a tag gets the record. A server cut
// off from the leader answers 503 before it looks at the tag. The record
// is a signer gateway's real one, so the log shows what a steady read
// costs before and after.
func TestGatewayKeysFeedNotModified(t *testing.T) {
	rr := httptest.NewRecorder()
	signerGatewayHandlers(t, true).clusterInternalGatewayKeys(rr, asRolePeer(httptest.NewRequest(http.MethodGet, cluster.PublicInternalGatewayKeysPath, nil), "wkr-1", cluster.JoinRoleWorker))
	var signed cluster.GatewayKeysAnswer
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &signed) != nil || len(signed.Entries) == 0 {
		t.Fatalf("a signer gateway's entries = %d %s", rr.Code, rr.Body.String())
	}
	stub := newGatewayKeysStub()
	stub.rec = signed.GatewayKeys
	h := newOwnedRecoveryHandlers(t, stub)
	get := func(tag string) *httptest.ResponseRecorder {
		path := cluster.PublicInternalGatewayKeysPath
		if tag != "" {
			path += "?" + url.Values{cluster.GatewayKeysTagParam: {tag}}.Encode()
		}
		rr := httptest.NewRecorder()
		h.clusterInternalGatewayKeys(rr, asRolePeer(httptest.NewRequest(http.MethodGet, path, nil), "wkr-1", cluster.JoinRoleWorker))
		return rr
	}
	held := cluster.GatewayKeysTag(stub.rec)
	other := cluster.GatewayKeysTag(cluster.GatewayKeys{Generation: stub.rec.Generation, Entries: stub.rec.Entries[:1]})
	for _, tc := range []struct {
		name, tag string
		code      int
	}{
		{"no tag", "", http.StatusOK},
		{"the record's tag", held, http.StatusNotModified},
		{"another record's tag", other, http.StatusOK},
		{"not a tag", "x", http.StatusOK},
	} {
		rr := get(tc.tag)
		if rr.Code != tc.code {
			t.Fatalf("%s = %d %s, want %d", tc.name, rr.Code, rr.Body.String(), tc.code)
		}
		if tc.code == http.StatusNotModified {
			if rr.Body.Len() != 0 {
				t.Fatalf("%s: a 304 with a body: %s", tc.name, rr.Body.String())
			}
			continue
		}
		var got cluster.GatewayKeys
		if json.Unmarshal(rr.Body.Bytes(), &got) != nil || cluster.GatewayKeysTag(got) != held {
			t.Fatalf("%s = %s, want the record", tc.name, rr.Body.String())
		}
	}
	t.Logf("a steady read of a %d-entry record: %d body bytes in full, %d not modified", len(stub.rec.Entries), get("").Body.Len(), get(held).Body.Len())
	stub.stale = true
	if rr := get(held); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a stale server, the record's tag = %d", rr.Code)
	}
}
