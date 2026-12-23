package cluster

import (
	"context"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// twoLaneRig links gw-1 to orch-1 on two lanes. refuse decides Authorize.
func twoLaneRig(t *testing.T, refuse func(id string, leaf *x509.Certificate) error) (*LinkServer, *LinkClient) {
	t.Helper()
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	answer := LinkInfo{NodeID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}, Lanes: 2}
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
		Lanes:     2,
		Authorize: refuse,
		Handlers: map[string]LinkStreamHandler{
			LinkStreamCall: echoHandler,
			LinkStreamSync: linkSyncHandler(func(string, LinkReport) {}, func() LinkInfo { return answer }),
		},
	})
	cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr}})
	linkWait(t, "two lanes", func() bool {
		return linkLaneCount(srv.reg, "gw-1") == 2 && linkLaneCount(cli.reg, "orch-1") == 2
	})
	return srv, cli
}

// TestLinkSweepDropsADeletedGatewayWithoutLaneZero is the regression test
// for BYOC M1 review r2 (core P3 1): the delete lands while the gateway's
// lane 0 is down, so no sync runs the recheck. The server's own sweep must
// still end lane 1, and the gateway's redials are refused.
func TestLinkSweepDropsADeletedGatewayWithoutLaneZero(t *testing.T) {
	var denied atomic.Bool
	srv, cli := twoLaneRig(t, func(id string, _ *x509.Certificate) error {
		if denied.Load() && id == "gw-1" {
			return ErrPeerDeleted
		}
		return nil
	})
	denied.Store(true)
	_ = linkLanesOf(srv.reg, "gw-1")[0].mux.Close()
	deadline := time.Now().Add(2*linkSyncEvery + time.Second)
	for srv.IsLinked("gw-1") {
		if time.Now().After(deadline) {
			t.Fatalf("the deleted gw-1 is still linked after two sync periods (lanes held: %d)", linkLaneCount(srv.reg, "gw-1"))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if c, err := cli.Open(context.Background(), "orch-1", LinkStreamCall, "x"); err == nil {
		got, rerr := roundTrip(t, c, "hi", len("gw-1|x|hi"))
		_ = c.Close()
		if rerr == nil && got == "gw-1|x|hi" {
			t.Fatal("the deleted gw-1 still carries calls to orch-1")
		}
	}
}

// TestLinkRecheckSessionsJudgesEachCertificate: each session is judged on
// the certificate it was opened with, so a session opened with a key since
// replaced ends while the gateway's other session stays.
func TestLinkRecheckSessionsJudgesEachCertificate(t *testing.T) {
	var stale atomic.Pointer[x509.Certificate]
	srv, _ := twoLaneRig(t, func(_ string, leaf *x509.Certificate) error {
		if leaf == stale.Load() {
			return errors.New("key replaced")
		}
		return nil
	})
	lanes := linkLanesOf(srv.reg, "gw-1")
	stale.Store(lanes[1].leaf)
	revoked := linkSessionRefusals.Get("revoked")
	before := int64(0)
	if revoked != nil {
		before = revoked.(interface{ Value() int64 }).Value()
	}
	srv.recheckSessions()
	if !lanes[1].mux.IsClosed() || lanes[0].mux.IsClosed() {
		t.Fatalf("lane 0 closed %v, lane 1 closed %v: want only lane 1", lanes[0].mux.IsClosed(), lanes[1].mux.IsClosed())
	}
	if got := linkSessionRefusals.Get("revoked").(interface{ Value() int64 }).Value(); got != before+1 {
		t.Fatalf("revoked refusals %d, want %d", got, before+1)
	}
	// With nothing refused, the sweep ends nothing.
	stale.Store(nil)
	srv.recheckSessions()
	if lanes[0].mux.IsClosed() {
		t.Fatal("a sweep with nothing refused ended lane 0")
	}
}

// TestLinkSweepStopsWithClose: the sweep ends with the server, and a
// server with no Authorize runs none.
func TestLinkSweepStopsWithClose(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer})
	for _, authorize := range []func(string, *x509.Certificate) error{nil, func(string, *x509.Certificate) error { return nil }} {
		srv, err := NewLinkServer(LinkServerConfig{TLS: tlsByID["orch-1"], Authorize: authorize})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.Listen("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { _ = srv.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not return: the sweep outlived the server")
		}
	}
}
