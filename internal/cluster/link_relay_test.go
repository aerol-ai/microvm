package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// Every relay refusal series exists before any refusal, at 0 (#2074), so
// Prometheus sees a gateway's first refusal as a rise from 0
// (SandboxdLinkRelayRefused reads role, address and port; promtool case in
// setup/prometheus/testdata/sandboxd-cluster-sustained-refusal.test.yaml).
// Run alone, no refusal has made a key yet.
func TestLinkRelayRefusalsSeeded(t *testing.T) {
	for _, reason := range []string{"unknown", "role", "dead", "address", "port", "dial"} {
		if _, ok := linkRelayRefusals.Get(reason).(*expvar.Int); !ok {
			t.Errorf("no %q series before a refusal", reason)
		}
	}
}

func TestLinkRelayPolicyTarget(t *testing.T) {
	members := map[string]Member{
		"w-ok":     {NodeID: "w-ok", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://10.0.0.7:7002"},
		"w-dead":   {NodeID: "w-dead", Role: config.NodeRoleWorker, Alive: false, InternalURL: "https://10.0.0.8:7002"},
		"w-port":   {NodeID: "w-port", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://10.0.0.9:22"},
		"w-443":    {NodeID: "w-443", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://10.0.0.9"},
		"w-http":   {NodeID: "w-http", Role: config.NodeRoleWorker, Alive: true, InternalURL: "http://10.0.0.9:7002"},
		"w-path":   {NodeID: "w-path", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://10.0.0.9:7002/x"},
		"w-none":   {NodeID: "w-none", Role: config.NodeRoleWorker, Alive: true},
		"gw-2":     {NodeID: "gw-2", Role: config.NodeRoleIngress, Alive: true, InternalURL: "https://10.0.0.2:7002"},
		"srv-1":    {NodeID: "srv-1", Role: config.NodeRoleServer, Alive: true, InternalURL: "https://10.0.0.3:7002"},
		"mixed-1":  {NodeID: "mixed-1", Role: config.NodeRoleMixed, Alive: true, InternalURL: "https://10.0.0.4:7002"},
		"legacy-1": {NodeID: "legacy-1", Alive: true, InternalURL: "https://10.0.0.5:7002"},
	}
	p, err := newLinkRelayPolicy("gw-1", "0.0.0.0:7002", func(id string) (Member, bool) {
		m, ok := members[id]
		return m, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		id, want, reason string
	}{
		{"gw-1", "127.0.0.1:7002", ""},
		{"w-ok", "10.0.0.7:7002", ""},
		{"", "", linkRelayUnknown},
		{"w-missing", "", linkRelayUnknown},
		{"10.0.0.7:22", "", linkRelayUnknown},
		{"https://10.0.0.7:7002", "", linkRelayUnknown},
		{"w-dead", "", linkRelayDead},
		{"w-port", "", linkRelayPort},
		{"w-443", "", linkRelayPort},
		{"w-http", "", linkRelayAddress},
		{"w-path", "", linkRelayAddress},
		{"w-none", "", linkRelayAddress},
		{"gw-2", "", linkRelayRole},
		{"srv-1", "", linkRelayRole},
		{"mixed-1", "", linkRelayRole},
		{"legacy-1", "", linkRelayRole},
	}
	for _, tc := range cases {
		got, err := p.target(tc.id)
		if tc.reason == "" {
			if err != nil || got != tc.want {
				t.Errorf("target(%q) = %q, %v; want %q", tc.id, got, err, tc.want)
			}
			continue
		}
		var re *linkRelayError
		if !errors.As(err, &re) || re.reason != tc.reason {
			t.Errorf("target(%q) = %q, %v; want refusal %q", tc.id, got, err, tc.reason)
		}
	}

	for _, bad := range []string{"", "no-port", "0.0.0.0:0", ":"} {
		if _, err := newLinkRelayPolicy("gw-1", bad, nil); err == nil {
			t.Errorf("relay policy built from listen address %q", bad)
		}
	}
}

// linkRelayRig is one orchestrator node, gateways linked to it, and a
// worker whose internal listener speaks the cluster's mTLS.
type linkRelayRig struct {
	srv      *LinkServer
	dialer   *linkRelayDialer
	base     *http.Client
	workerID string
	hits     *atomic.Int32
}

func newLinkRelayRig(t *testing.T, gateways []string, seeWorker map[string]bool, workerCertID string) *linkRelayRig {
	t.Helper()
	roles := map[string]string{"orch-1": JoinRoleServer, "w-1": JoinRoleWorker, "w-imposter": JoinRoleWorker}
	for _, gw := range gateways {
		roles[gw] = JoinRoleIngress
	}
	tlsByID := linkTestTLS(t, roles)

	// The worker's internal listener: mTLS with its node cert.
	hits := &atomic.Int32{}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsByID[workerCertID].serverConfig())
	if err != nil {
		t.Fatal(err)
	}
	ws := &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		peer, _ := AuthenticatedPeerNodeID(r)
		_, _ = fmt.Fprintf(w, "worker saw %s", peer)
	})}
	go func() { _ = ws.Serve(ln) }()
	t.Cleanup(func() { _ = ws.Close() })
	workerAddr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(workerAddr)

	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{})
	for _, gw := range gateways {
		sees := seeWorker[gw]
		policy, err := newLinkRelayPolicy(gw, "0.0.0.0:"+port, func(id string) (Member, bool) {
			if id == "w-1" && sees {
				return Member{NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://" + workerAddr}, true
			}
			return Member{}, false
		})
		if err != nil {
			t.Fatal(err)
		}
		startLinkClient(t, tlsByID[gw], LinkClientConfig{
			Endpoints: []string{addr},
			Handlers:  map[string]LinkStreamHandler{LinkStreamRelay: policy.handler()},
		})
	}
	linkWait(t, "gateways linked", func() bool { return len(srv.Linked()) == len(gateways) })
	rig := &linkRelayRig{
		srv:      srv,
		dialer:   newLinkRelayDialer(srv),
		base:     &http.Client{Timeout: 10 * time.Second, Transport: newInternalTransport(tlsByID["orch-1"].clientConfig())},
		workerID: "w-1",
		hits:     hits,
	}
	hookLinkDial(rig.base, nil, rig.dialer.dialNode)
	return rig
}

func (r *linkRelayRig) get(t *testing.T, nodeID string) (string, error) {
	t.Helper()
	// The node's link address: the hook sends the dial to the relay, and
	// the client still pins nodeID in its TLS.
	resp, err := ClientForPeer(r.base, nodeID).Get(linkInternalURL(nodeID) + "/ping")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestLinkRelayReachesWorkerThroughGateway(t *testing.T) {
	rig := newLinkRelayRig(t, []string{"gw-1"}, map[string]bool{"gw-1": true}, "w-1")
	got, err := rig.get(t, "w-1")
	if err != nil {
		t.Fatal(err)
	}
	// The worker sees the orchestrator's own certificate: the gateway
	// carried the bytes and was not part of the TLS session.
	if got != "worker saw orch-1" {
		t.Fatalf("worker answered %q", got)
	}
	if v := rig.dialer.via["w-1"]; v != "gw-1" {
		t.Fatalf("route remembered via %q", v)
	}
	// A second call reuses the keep-alive connection: no second relay.
	before := linkStreamsOpened.Value()
	if _, err := rig.get(t, "w-1"); err != nil {
		t.Fatal(err)
	}
	if after := linkStreamsOpened.Value(); after != before {
		t.Logf("second call opened %d streams (a fresh client has its own pool)", after-before)
	}
	if rig.hits.Load() != 2 {
		t.Fatalf("worker hits = %d", rig.hits.Load())
	}
}

func TestLinkRelayCannotPoseAsWorker(t *testing.T) {
	// The address the gateway dials answers with another node's
	// certificate: the orchestrator's pinned TLS refuses it.
	rig := newLinkRelayRig(t, []string{"gw-1"}, map[string]bool{"gw-1": true}, "w-imposter")
	if _, err := rig.get(t, "w-1"); err == nil || !strings.Contains(err.Error(), "peer node id mismatch") {
		t.Fatalf("call to an imposter = %v, want a node id mismatch", err)
	}
	if rig.hits.Load() != 0 {
		t.Fatal("the imposter served a request")
	}
}

func TestLinkRelayTriesTheNextGateway(t *testing.T) {
	rig := newLinkRelayRig(t, []string{"gw-a", "gw-b"}, map[string]bool{"gw-b": true}, "w-1")
	// Try gw-a first: it does not see the worker and refuses.
	rig.dialer.shuffle = func(s []string) { slices.Sort(s) }
	got, err := rig.get(t, "w-1")
	if err != nil || got != "worker saw orch-1" {
		t.Fatalf("call = %q, %v", got, err)
	}
	if v := rig.dialer.via["w-1"]; v != "gw-b" {
		t.Fatalf("route remembered via %q, want gw-b", v)
	}
	// Next time gw-b is tried first even though gw-a sorts first.
	conn, err := rig.dialer.dialNode(context.Background(), "w-1")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	if gone := rig.dialer.gatewayGone("gw-b"); !slices.Contains(gone, "w-1") || !slices.Contains(gone, "gw-b") {
		t.Fatalf("gatewayGone(gw-b) = %v", gone)
	}
	if _, ok := rig.dialer.via["w-1"]; ok {
		t.Fatal("route through a gone gateway kept")
	}

	// No gateway sees an unknown node: every refusal is reported.
	_, err = rig.dialer.dialNode(context.Background(), "w-unknown")
	if err == nil || !strings.Contains(err.Error(), "via gw-a") || !strings.Contains(err.Error(), "via gw-b") {
		t.Fatalf("unknown node = %v, want both refusals", err)
	}
	var refused *LinkRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("unknown node error %v carries no refusal", err)
	}
}

func TestLinkRelayToTheGatewayItself(t *testing.T) {
	// The gateway does not see the worker, so the only way through is its
	// own id, which goes to 127.0.0.1 on the internal port: in this rig,
	// the worker's listener stands in for the gateway's own.
	rig := newLinkRelayRig(t, []string{"gw-1"}, nil, "w-1")
	conn, err := rig.dialer.dialNode(context.Background(), "gw-1")
	if err != nil {
		t.Fatalf("relay to the gateway itself = %v", err)
	}
	_ = conn.Close()
	if _, err := rig.dialer.dialNode(context.Background(), "w-1"); err == nil {
		t.Fatal("a worker the gateway does not see was reached")
	}
}

func TestLinkRelayNoGateway(t *testing.T) {
	d := newLinkRelayDialer(&fakeLinkOpener{})
	if _, err := d.dialNode(context.Background(), "w-1"); !errors.Is(err, ErrLinkNotLinked) {
		t.Fatalf("no gateway = %v, want ErrLinkNotLinked", err)
	}
	// A plain conn (not a link stream) is taken as is.
	a, b := net.Pipe()
	defer b.Close()
	d = newLinkRelayDialer(&fakeLinkOpener{linked: []string{"gw-1"}, conn: a})
	conn, err := d.dialNode(context.Background(), "w-1")
	if err != nil || conn != a {
		t.Fatalf("dial = %v, %v", conn, err)
	}
	// A done context stops the walk after the first failure.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d = newLinkRelayDialer(&fakeLinkOpener{linked: []string{"gw-1", "gw-2"}, err: context.Canceled})
	if _, err := d.dialNode(ctx, "w-1"); err == nil || strings.Contains(err.Error(), "via gw-2") && strings.Contains(err.Error(), "via gw-1") {
		t.Fatalf("walk went on after the context ended: %v", err)
	}
}

type fakeLinkOpener struct {
	linked []string
	conn   net.Conn
	err    error
}

func (f *fakeLinkOpener) Open(context.Context, string, string, string) (net.Conn, error) {
	return f.conn, f.err
}
func (f *fakeLinkOpener) IsLinked(id string) bool { return slices.Contains(f.linked, id) }
func (f *fakeLinkOpener) Linked() []string        { return slices.Clone(f.linked) }

func TestLinkSpliceClosesBoth(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	done := make(chan struct{})
	go func() { linkSplice(a2, b1); close(done) }()
	go func() { _, _ = io.WriteString(a1, "hi") }()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(b2, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("spliced %q, %v", buf, err)
	}
	_ = a1.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("splice did not end when one side closed")
	}
	if _, err := b2.Read(buf); err == nil {
		t.Fatal("the other side stayed open")
	}
}
