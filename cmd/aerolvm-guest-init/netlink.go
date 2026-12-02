package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
)

// The guest's network, set up the way the kernel's ip= argument set it up
// on the command line before (internal/runtime/firecracker coldBootArgs):
// the loopback and the sandbox's interface up, its IPv4 address, and a
// default route through the host's end of the TAP. Three rtnetlink
// requests, built here byte for byte (include/uapi/linux/{netlink,
// rtnetlink,if_addr}.h), so the init needs no tool and no package outside
// the standard library. Host byte order: the guest is x86_64, and netlink
// is always the host's order.

// Numbers from the kernel's headers. Named here, not taken from package
// syscall, so the messages build and test on any machine.
const (
	nlmsgHdrLen     = 16
	nlmsgError      = 2
	nlmFRequest     = 0x1
	nlmFAck         = 0x4
	nlmFReplace     = 0x100
	nlmFCreate      = 0x400
	rtmNewLink      = 16
	rtmNewAddr      = 20
	rtmNewRoute     = 24
	afUnspec        = 0
	afInet          = 2
	iffUp           = 0x1
	ifaAddress      = 1
	ifaLocal        = 2
	rtaOif          = 4
	rtaGateway      = 5
	rtTableMain     = 254
	rtprotBoot      = 3
	rtScopeUniverse = 0
	rtnUnicast      = 1
)

var nlOrder = binary.NativeEndian

// nlMessage is one netlink message: its header, then body, then attrs.
func nlMessage(typ, flags uint16, seq uint32, body []byte, attrs ...[]byte) []byte {
	n := nlmsgHdrLen + len(body)
	for _, a := range attrs {
		n += len(a)
	}
	m := make([]byte, nlmsgHdrLen, n)
	nlOrder.PutUint32(m[0:], uint32(n))
	nlOrder.PutUint16(m[4:], typ)
	nlOrder.PutUint16(m[6:], flags)
	nlOrder.PutUint32(m[8:], seq)
	// Bytes 12-15, the sender's port ID, stay 0: the kernel fills it in.
	m = append(m, body...)
	for _, a := range attrs {
		m = append(m, a...)
	}
	return m
}

// rtAttr is one route attribute, padded to 4 bytes.
func rtAttr(typ uint16, data []byte) []byte {
	n := 4 + len(data)
	a := make([]byte, (n+3)&^3)
	nlOrder.PutUint16(a[0:], uint16(n))
	nlOrder.PutUint16(a[2:], typ)
	copy(a[4:], data)
	return a
}

// linkUpRequest is RTM_NEWLINK setting IFF_UP on interface index
// (struct ifinfomsg: family, pad, type, index, flags, change).
func linkUpRequest(index int, seq uint32) []byte {
	body := make([]byte, 16)
	body[0] = afUnspec
	nlOrder.PutUint32(body[4:], uint32(index))
	nlOrder.PutUint32(body[8:], iffUp)
	nlOrder.PutUint32(body[12:], iffUp)
	return nlMessage(rtmNewLink, nlmFRequest|nlmFAck, seq, body)
}

// addrRequest is RTM_NEWADDR: ip/prefix on interface index (struct
// ifaddrmsg: family, prefix length, flags, scope, index), as `ip addr
// replace` sends it.
func addrRequest(index int, ip net.IP, prefix int, seq uint32) []byte {
	body := make([]byte, 8)
	body[0] = afInet
	body[1] = byte(prefix)
	body[3] = rtScopeUniverse
	nlOrder.PutUint32(body[4:], uint32(index))
	ip4 := ip.To4()
	return nlMessage(rtmNewAddr, nlmFRequest|nlmFAck|nlmFCreate|nlmFReplace, seq, body,
		rtAttr(ifaLocal, ip4), rtAttr(ifaAddress, ip4))
}

// defaultRouteRequest is RTM_NEWROUTE: the default IPv4 route through
// gateway on interface index (struct rtmsg: family, dst_len, src_len, tos,
// table, protocol, scope, type, flags), as the kernel's ip= set it.
func defaultRouteRequest(index int, gateway net.IP, seq uint32) []byte {
	body := make([]byte, 12)
	body[0] = afInet
	body[4] = rtTableMain
	body[5] = rtprotBoot
	body[6] = rtScopeUniverse
	body[7] = rtnUnicast
	oif := make([]byte, 4)
	nlOrder.PutUint32(oif, uint32(index))
	return nlMessage(rtmNewRoute, nlmFRequest|nlmFAck|nlmFCreate|nlmFReplace, seq, body,
		rtAttr(rtaGateway, gateway.To4()), rtAttr(rtaOif, oif))
}

// errNoAck: the kernel's answer held no acknowledgement of the request.
var errNoAck = errors.New("netlink: no acknowledgement of the request")

// parseAck reads the kernel's answer to the request numbered seq: nil for
// its acknowledgement (an NLMSG_ERROR with error 0), the errno it carries
// otherwise.
func parseAck(resp []byte, seq uint32) error {
	for len(resp) >= nlmsgHdrLen {
		n := int(nlOrder.Uint32(resp[0:]))
		if n < nlmsgHdrLen || n > len(resp) {
			return fmt.Errorf("netlink: a message of %d bytes in %d", n, len(resp))
		}
		if nlOrder.Uint16(resp[4:]) == nlmsgError && nlOrder.Uint32(resp[8:]) == seq {
			if n < nlmsgHdrLen+4 {
				return errors.New("netlink: an error message cut short")
			}
			if code := int32(nlOrder.Uint32(resp[nlmsgHdrLen:])); code != 0 {
				return syscall.Errno(-code)
			}
			return nil
		}
		resp = resp[min((n+3)&^3, len(resp)):]
	}
	return errNoAck
}
