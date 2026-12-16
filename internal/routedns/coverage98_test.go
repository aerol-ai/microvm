package routedns

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestProbeNameAnswersTheBootCheck(t *testing.T) {
	rr, code := newTestResponder().answer(ProbeName, dns.TypeA)
	a, ok := rr.(*dns.A)
	if !ok || code != dns.RcodeSuccess || a.A.String() != ProbeIP {
		t.Fatalf("probe answer = %v code=%d", rr, code)
	}
}

// A zero TTL and a nil clock are the defaults a responder is constructed
// with. The flood cap throws the map away once it passes 100000 names, so
// one remembered miss cannot grow without bound.
func TestRememberNegativeDefaultsAndFloodCap(t *testing.T) {
	r := newTestResponder()
	r.now = nil
	r.NegativeTTL = 0
	r.negative = make(map[string]time.Time, 100001)
	for i := 0; i < 100001; i++ {
		r.negative[strconv.Itoa(i)] = time.Unix(1, 0)
	}
	r.rememberNegative("overflow.sandbox.test")
	if len(r.negative) != 1 {
		t.Fatalf("negative cache size = %d after the flood cap, want 1", len(r.negative))
	}
	if _, ok := r.negative["overflow.sandbox.test"]; !ok {
		t.Fatal("the name that tripped the cap was not remembered")
	}
}

// UDP on a port whose TCP side is already taken: ListenAndServe must close
// the packet conn it just bound, or the next retry finds it still held.
func TestListenAndServeClosesUDPWhenTCPIsTaken(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	addr := tcp.Addr().String()
	// The number has to be free for UDP; a clash there fails the first
	// bind and never reaches the TCP close.
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = udp.Close()

	if err := newTestResponder().ListenAndServe(context.Background(), addr); err == nil {
		t.Fatal("ListenAndServe bound TCP that was already taken")
	}
	udp, err = net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("UDP port leaked after the TCP bind failed: %v", err)
	}
	_ = udp.Close()
}
