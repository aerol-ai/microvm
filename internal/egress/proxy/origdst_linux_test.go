package proxy

import (
	"net"
	"strings"
	"testing"
)

// checkOriginalDstOfPlainTCP: no REDIRECT rule touched c, so conntrack has
// no original destination for it and the kernel refuses SO_ORIGINAL_DST.
// The answer for a redirected connection needs iptables and root.
func checkOriginalDstOfPlainTCP(t *testing.T, c net.Conn) {
	t.Helper()
	if dst, err := OriginalDst(c); err == nil || !strings.Contains(err.Error(), "SO_ORIGINAL_DST") {
		t.Fatalf("tcp original dst = %v, %v; want the SO_ORIGINAL_DST refusal", dst, err)
	}
}
