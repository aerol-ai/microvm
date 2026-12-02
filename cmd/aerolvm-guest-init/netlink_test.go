package main

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
)

// le builds the expected bytes: netlink is in host order, and the guest
// and every CI runner are little-endian.
func le(parts ...any) []byte {
	var b []byte
	for _, p := range parts {
		switch v := p.(type) {
		case uint8:
			b = append(b, v)
		case uint16:
			b = binary.LittleEndian.AppendUint16(b, v)
		case uint32:
			b = binary.LittleEndian.AppendUint32(b, v)
		case []byte:
			b = append(b, v...)
		}
	}
	return b
}

func TestNetlinkRequests(t *testing.T) {
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("big-endian machine: the expected bytes below are little-endian")
	}
	for _, tc := range []struct {
		name string
		got  []byte
		want []byte
	}{
		// struct nlmsghdr, then struct ifinfomsg: IFF_UP in flags and change.
		{"link up", linkUpRequest(2, 7), le(uint32(32), uint16(16), uint16(0x5), uint32(7), uint32(0),
			uint8(0), uint8(0), uint16(0), uint32(2), uint32(1), uint32(1))},
		// struct ifaddrmsg, then IFA_LOCAL and IFA_ADDRESS.
		{"address", addrRequest(3, net.IPv4(172, 16, 0, 2), 30, 8), le(uint32(40), uint16(20), uint16(0x505), uint32(8), uint32(0),
			uint8(2), uint8(30), uint8(0), uint8(0), uint32(3),
			uint16(8), uint16(2), []byte{172, 16, 0, 2}, uint16(8), uint16(1), []byte{172, 16, 0, 2})},
		// struct rtmsg (main table, boot protocol, universe, unicast), then
		// RTA_GATEWAY and RTA_OIF.
		{"default route", defaultRouteRequest(3, net.IPv4(172, 16, 0, 1), 9), le(uint32(44), uint16(24), uint16(0x505), uint32(9), uint32(0),
			uint8(2), uint8(0), uint8(0), uint8(0), uint8(254), uint8(3), uint8(0), uint8(1), uint32(0),
			uint16(8), uint16(5), []byte{172, 16, 0, 1}, uint16(8), uint16(4), uint32(3))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if string(tc.got) != string(tc.want) {
				t.Errorf("\n got % x\nwant % x", tc.got, tc.want)
			}
		})
	}
	// An attribute is padded to 4 bytes; its length field says its own.
	if a := rtAttr(1, []byte{1, 2, 3, 4, 5}); len(a) != 12 || binary.NativeEndian.Uint16(a) != 9 {
		t.Errorf("rtAttr of 5 bytes = % x", a)
	}
}

func TestParseAck(t *testing.T) {
	req := linkUpRequest(1, 5)
	other := linkUpRequest(1, 6)
	short := ackFor(req, 0)[:16]
	binary.NativeEndian.PutUint32(short, 16)
	for _, tc := range []struct {
		name    string
		resp    []byte
		want    error
		wantErr string
	}{
		{name: "the acknowledgement", resp: ackFor(req, 0)},
		{name: "the kernel's errno", resp: ackFor(req, 1), want: syscall.Errno(1)},
		{name: "another request's answer first", resp: append(ackFor(other, 17), ackFor(req, 0)...)},
		{name: "only another request's answer", resp: ackFor(other, 0), want: errNoAck},
		{name: "nothing", resp: nil, want: errNoAck},
		{name: "a length past the end", resp: ackFor(req, 0)[:20], wantErr: "a message of 36 bytes in 20"},
		{name: "an error message cut short", resp: short, wantErr: "cut short"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := parseAck(tc.resp, 5)
			switch {
			case tc.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("parseAck = %v, want %q", err, tc.wantErr)
				}
			case !errors.Is(err, tc.want) && err != tc.want:
				t.Fatalf("parseAck = %v, want %v", err, tc.want)
			}
		})
	}
}
