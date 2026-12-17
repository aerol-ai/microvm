//go:build !linux

package proxy

import (
	"net"
	"testing"
)

// checkOriginalDstOfPlainTCP: off Linux there is no REDIRECT, so a TCP
// connection's original destination is its own local address.
func checkOriginalDstOfPlainTCP(t *testing.T, c net.Conn) {
	t.Helper()
	dst, err := OriginalDst(c)
	if err != nil || dst.String() != c.LocalAddr().String() {
		t.Fatalf("tcp original dst = %v, %v; want %v", dst, err, c.LocalAddr())
	}
}
