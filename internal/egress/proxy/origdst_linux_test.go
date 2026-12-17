package proxy

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

// checkOriginalDstOfPlainTCP: no REDIRECT rule touched c. Without
// conntrack loaded, the kernel refuses SO_ORIGINAL_DST. With it loaded (a
// GitHub runner, where Docker's NAT rules load it), conntrack tracks c
// anyway and answers with c's real destination, since nothing rewrote it.
// Either is right; any other address is not. The answer for a redirected
// connection needs iptables and root.
func checkOriginalDstOfPlainTCP(t *testing.T, c net.Conn) {
	t.Helper()
	dst, err := OriginalDst(c)
	if err != nil {
		if !strings.Contains(err.Error(), "SO_ORIGINAL_DST") {
			t.Fatalf("tcp original dst error = %v; want the SO_ORIGINAL_DST refusal", err)
		}
		return
	}
	if want := netip.MustParseAddrPort(c.RemoteAddr().String()); dst != want {
		t.Fatalf("tcp original dst = %v; want the refusal or the real destination %v", dst, want)
	}
}
