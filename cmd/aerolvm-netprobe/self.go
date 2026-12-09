package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/netprobe"
)

// sys is what the program reads of the guest; tests replace each part.
type sys struct {
	readFile func(name string) ([]byte, error)
	open     func(name string) (io.ReadCloser, error)
	addrs    func() ([]net.Addr, error)
}

func realSys() sys {
	return sys{
		readFile: os.ReadFile,
		open:     func(name string) (io.ReadCloser, error) { return os.Open(name) },
		addrs:    net.InterfaceAddrs,
	}
}

// self is what the guest sees of itself: its address, its default gateway
// and resolver (the host chose all three at BOOT; none is measured, so
// verify grades what the guest saw), and the agent's SHA-256, which PCR16
// names. A part it cannot read is left empty.
func (s sys) self(port int) netprobe.Self {
	out := netprobe.Self{Port: port}
	if addrs, err := s.addrs(); err == nil {
		out.Address = firstOwnIPv4(addrs)
	}
	if b, err := s.readFile("/proc/net/route"); err == nil {
		out.Gateway = defaultGateway(b)
	}
	if b, err := s.readFile("/etc/resolv.conf"); err == nil {
		out.Resolver = firstNameserver(b)
	}
	out.AgentSHA256 = s.fileSHA256(netprobe.AgentPath)
	return out
}

// firstOwnIPv4 is the first IPv4 address that is not loopback, unspecified,
// link-local or multicast: the address cmd/toolboxd sealedProxyHost picks.
func firstOwnIPv4(addrs []net.Addr) string {
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipn.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			continue
		}
		return ip.String()
	}
	return ""
}

// defaultGateway reads /proc/net/route: the gateway of the first route to
// 0.0.0.0/0 that has one (flag RTF_GATEWAY). The kernel writes addresses
// as host-order hex, little-endian on every machine AerolVM runs on.
func defaultGateway(route []byte) string {
	const rtfGateway = 0x2
	sc := bufio.NewScanner(bytes.NewReader(route))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&rtfGateway == 0 {
			continue
		}
		gw, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || gw == 0 {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(gw))
		return netip.AddrFrom4(b).String()
	}
	return ""
}

// firstNameserver is resolv.conf's first nameserver line's address.
func firstNameserver(conf []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(conf))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "nameserver" {
			return f[1]
		}
	}
	return ""
}

// fileSHA256 is "sha256:<hex>" of the file, read as a stream, or "" when it
// cannot be read.
func (s sys) fileSHA256(name string) string {
	f, err := s.open(name)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
