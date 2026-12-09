package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/netprobe"
)

func TestDefaultGateway(t *testing.T) {
	const head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	cases := []struct {
		name, route, want string
	}{
		// A Nitro guest's /30: 172.16.0.2/30 via 172.16.0.1.
		{"the default route", head +
			"eth0\t00000000\t010010AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
			"eth0\t000010AC\t00000000\t0001\t0\t0\t0\tFCFFFFFF\t0\t0\t0\n", "172.16.0.1"},
		{"the subnet route comes first", head +
			"eth0\t000010AC\t00000000\t0001\t0\t0\t0\tFCFFFFFF\t0\t0\t0\n" +
			"eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n", "192.168.0.1"},
		{"no gateway flag", head + "eth0\t00000000\t010010AC\t0001\t0\t0\t0\t00000000\t0\t0\t0\n", ""},
		{"no default route", head + "eth0\t000010AC\t00000000\t0001\t0\t0\t0\tFCFFFFFF\t0\t0\t0\n", ""},
		{"a zero gateway", head + "eth0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\t0\t0\t0\n", ""},
		{"bad hex", head + "eth0\t00000000\tZZZZ\t0003\t0\t0\t0\t00000000\t0\t0\t0\n", ""},
		{"bad flags", head + "eth0\t00000000\t010010AC\tZZ\t0\t0\t0\t00000000\t0\t0\t0\n", ""},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		if got := defaultGateway([]byte(tc.route)); got != tc.want {
			t.Errorf("%s: defaultGateway = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestFirstNameserver(t *testing.T) {
	cases := []struct{ conf, want string }{
		{"search svc.cluster.local\nnameserver 10.100.0.10\nnameserver 8.8.8.8\n", "10.100.0.10"},
		{"# nameserver 1.1.1.1\noptions ndots:5\n", ""},
		{"nameserver\n", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := firstNameserver([]byte(tc.conf)); got != tc.want {
			t.Errorf("firstNameserver(%q) = %q, want %q", tc.conf, got, tc.want)
		}
	}
}

func TestFirstOwnIPv4(t *testing.T) {
	ipn := func(s string) net.Addr {
		_, n, _ := net.ParseCIDR(s)
		ip, _, _ := net.ParseCIDR(s)
		n.IP = ip
		return n
	}
	cases := []struct {
		addrs []net.Addr
		want  string
	}{
		{[]net.Addr{ipn("127.0.0.1/8"), ipn("::1/128"), ipn("169.254.1.1/16"), ipn("172.16.0.2/30")}, "172.16.0.2"},
		{[]net.Addr{ipn("127.0.0.1/8"), &net.IPAddr{IP: net.ParseIP("10.0.0.1")}}, ""},
		{[]net.Addr{ipn("0.0.0.0/0"), ipn("224.0.0.1/4")}, ""},
		{nil, ""},
	}
	for _, tc := range cases {
		if got := firstOwnIPv4(tc.addrs); got != tc.want {
			t.Errorf("firstOwnIPv4(%v) = %q, want %q", tc.addrs, got, tc.want)
		}
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (failReader) Close() error             { return nil }

// self reads the guest's address, route, resolver and agent; a part it
// cannot read stays empty, and the rest still come.
func TestSelf(t *testing.T) {
	agent := "the agent's bytes"
	sum := sha256.Sum256([]byte(agent))
	files := map[string]string{
		"/proc/net/route":  "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n eth0\t00000000\t010010AC\t0003\t0\t0\t0\t00000000\n",
		"/etc/resolv.conf": "nameserver 172.16.0.1\n",
	}
	full := sys{
		readFile: func(name string) ([]byte, error) {
			if v, ok := files[name]; ok {
				return []byte(v), nil
			}
			return nil, fs.ErrNotExist
		},
		open: func(name string) (io.ReadCloser, error) {
			if name != netprobe.AgentPath {
				return nil, fs.ErrNotExist
			}
			return io.NopCloser(strings.NewReader(agent)), nil
		},
		addrs: func() ([]net.Addr, error) {
			return []net.Addr{&net.IPNet{IP: net.ParseIP("172.16.0.2"), Mask: net.CIDRMask(30, 32)}}, nil
		},
	}
	got := full.self(8790)
	want := netprobe.Self{Address: "172.16.0.2", Gateway: "172.16.0.1", Resolver: "172.16.0.1", AgentSHA256: "sha256:" + hex.EncodeToString(sum[:]), Port: 8790}
	if got != want {
		t.Fatalf("self = %+v, want %+v", got, want)
	}

	none := sys{
		readFile: func(string) ([]byte, error) { return nil, fs.ErrNotExist },
		open:     func(string) (io.ReadCloser, error) { return nil, fs.ErrNotExist },
		addrs:    func() ([]net.Addr, error) { return nil, errors.New("no interfaces") },
	}
	if got := none.self(1); got != (netprobe.Self{Port: 1}) {
		t.Fatalf("self with nothing readable = %+v", got)
	}
	broken := none
	broken.open = func(string) (io.ReadCloser, error) { return failReader{}, nil }
	if got := broken.fileSHA256(netprobe.AgentPath); got != "" {
		t.Fatalf("fileSHA256 of a file that fails to read = %q", got)
	}
}

func TestRealSys(t *testing.T) {
	s := realSys()
	if s.readFile == nil || s.open == nil || s.addrs == nil {
		t.Fatal("a seam is unset")
	}
	if got := s.fileSHA256("/nonexistent/aerolvm-netprobe"); got != "" {
		t.Fatalf("fileSHA256 of a missing file = %q", got)
	}
	if _, err := s.open("/nonexistent/aerolvm-netprobe"); err == nil {
		t.Fatal("open of a missing file worked")
	}
}
