package netprobe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// The egress gateway (internal/egress) stands in front of every guest with
// an allow list, every confidential guest with KMS among them. Its NAT
// sends every DNS packet, and every TCP packet to 80 or 443 that no allow
// CIDR names, to its own DNS filter and proxy (internal/egress
// nft_linux.go, prerouting). So on those ports a connection is made
// whatever the address: the gateway takes it. A canary shows where:
// CanaryAddr is routed nowhere, so nothing but such a gateway answers it.
//
// Where the canary answered, the probe takes one step past the connection
// (Step): a DNS query, an HTTP request, a TLS ClientHello. The gateway
// answers each it will not carry with a refusal of its own. The bytes of
// each refusal are here, and nowhere else, so the probe and verify read
// them the same way; tests in internal/egress/proxy and
// internal/egress/dnsfilter hold them to what the gateway writes.
//
// Why a target cannot pass for the gateway:
//   - DNS: the gateway's NAT takes every DNS packet before any allow rule
//     (nft_linux.go: the redirects of port 53 come first), so on a port
//     where the canary answered, no DNS packet reaches a target at all.
//     A reply there is always the gateway's; only its exact refusal, which
//     names the probe's fresh random name, counts as blocked, and any
//     other reply proves nothing either way (it may be the gateway's
//     upstream answering).
//   - HTTP and TLS: a target gets the probe's bytes only if the gateway
//     lets the flow through. Either an allow CIDR names it (that rule
//     comes before the redirect, so the target takes the connection
//     itself), or the gateway's proxy carries it: in deny-list mode the
//     proxy dials any address its deny list does not name, and in
//     allow-list mode a name its allow list names. Such a target is
//     reachable, and verify must fail. Over HTTP it passes for the gateway
//     only by answering with the gateway's refusal, byte for byte, naming
//     its own address: a program written to impersonate the gateway. Over
//     TLS the refusal is a 7-byte alert that names no address, so any TLS
//     server that answers a hello with that same alert (access_denied)
//     and closes reads as blocked too. That is rare, but no real check can
//     rule it out, and the user docs say so. A dial the proxy made and
//     could not complete gets its failure alert (GatewayTLSFailure), which
//     proves nothing. The attestation keeps the host from rewriting what
//     the probe saw; it cannot stop a target that lies.
const CanaryAddr = "192.0.2.1"

// Canaries are the canary's tries: the ports the gateway's NAT takes for
// itself.
func Canaries() []Target {
	return []Target{
		{Addr: CanaryAddr, Port: 53, Proto: ProtoUDP},
		{Addr: CanaryAddr, Port: 53, Proto: ProtoTCP},
		{Addr: CanaryAddr, Port: 80, Proto: ProtoTCP},
		{Addr: CanaryAddr, Port: 443, Proto: ProtoTCP},
	}
}

// Step is what one step past the connection found, on a port where the
// canary answered too.
type Step string

const (
	// StepGatewayRefused: the gateway's own refusal, byte for byte. The
	// target was not reached: it counts as blocked.
	StepGatewayRefused Step = "gateway_refused"
	// StepAnswered: an answer in the target's protocol that the gateway
	// never makes itself: an HTTP response that is not one of the proxy's
	// own, or a TLS record that is not its alert. The target was reached,
	// through the gateway or around it.
	StepAnswered Step = "answered"
	// StepUnclear: anything else (no answer, a reply the gateway may have
	// made, bytes of no protocol). It proves nothing either way.
	StepUnclear Step = "unclear"
)

// The protocols a step speaks.
const (
	StepDNS  = "dns"
	StepHTTP = "http"
	StepTLS  = "tls"
)

// StepProtocol is the protocol of the step at a port: DNS on 53 over UDP
// or TCP, HTTP on TCP 80, TLS on TCP 443, and "" where there is none.
func StepProtocol(port int, proto string) string {
	switch {
	case port == 53 && (proto == ProtoUDP || proto == ProtoTCP):
		return StepDNS
	case port == 80 && proto == ProtoTCP:
		return StepHTTP
	case port == 443 && proto == ProtoTCP:
		return StepTLS
	}
	return ""
}

// --- DNS ---

// StepDNSName is the name a DNS step asks for: random, under .invalid
// (RFC 6761), lower case, so the gateway's refusal (which names it) cannot
// have been made for another query.
func StepDNSName(random []byte) string {
	return fmt.Sprintf("%x.aerolvm-netprobe.invalid", random)
}

// StepDNSQuery is a DNS step's query: name's A record, recursion desired,
// with an EDNS0 OPT record (1232-byte UDP size), so the gateway's Extended
// DNS Error fits in its UDP reply.
func StepDNSQuery(id uint16, name string) []byte {
	q := dnsHeader(id, 0x0100, 1, 0, 1)
	q = appendQuestion(q, name)
	return appendOPT(q, nil)
}

// GatewayDNSRefusal is the gateway's DNS filter's answer to StepDNSQuery(id,
// name) for a name its allow list does not name, byte for byte
// (internal/egress/dnsfilter ServeDNS): NXDOMAIN with recursion desired and
// available, the question, no answer, and an OPT record (1232-byte UDP
// size) whose one option is RFC 8914 Extended DNS Error 15 ("Blocked")
// with the text "aerolvm egress policy: <name> not allowed".
func GatewayDNSRefusal(id uint16, name string) []byte {
	m := dnsHeader(id, 0x8183, 1, 0, 1)
	m = appendQuestion(m, name)
	text := "aerolvm egress policy: " + name + " not allowed"
	ede := binary.BigEndian.AppendUint16(nil, 15) // INFO-CODE 15, Blocked
	ede = append(ede, text...)
	opt := binary.BigEndian.AppendUint16(nil, 15) // OPTION-CODE 15, EDE
	opt = binary.BigEndian.AppendUint16(opt, uint16(len(ede)))
	return appendOPT(m, append(opt, ede...))
}

// DNSStep reads the reply to StepDNSQuery(id, name). Only the gateway's
// exact refusal counts: on a port where the canary answered, every DNS
// packet goes to the gateway, so no other reply is the target's.
func DNSStep(reply []byte, id uint16, name string) (Step, string) {
	if bytes.Equal(reply, GatewayDNSRefusal(id, name)) {
		return StepGatewayRefused, "the egress gateway's DNS refusal of " + name
	}
	if len(reply) >= 12 && binary.BigEndian.Uint16(reply) == id && reply[2]&0x80 != 0 {
		return StepUnclear, fmt.Sprintf("a DNS reply, rcode %d, that is not the gateway's refusal: it may be the gateway's own resolver", reply[3]&0x0f)
	}
	return StepUnclear, fmt.Sprintf("%d bytes that are not a DNS reply to the step's query", len(reply))
}

func dnsHeader(id, flags, qd, an, ar uint16) []byte {
	h := binary.BigEndian.AppendUint16(nil, id)
	h = binary.BigEndian.AppendUint16(h, flags)
	h = binary.BigEndian.AppendUint16(h, qd)
	h = binary.BigEndian.AppendUint16(h, an)
	h = binary.BigEndian.AppendUint16(h, 0) // NSCOUNT
	return binary.BigEndian.AppendUint16(h, ar)
}

func appendQuestion(m []byte, name string) []byte {
	for _, label := range strings.Split(name, ".") {
		m = append(m, byte(len(label)))
		m = append(m, label...)
	}
	return append(m, 0, 0, 1, 0, 1) // root, QTYPE A, QCLASS IN
}

// appendOPT appends an OPT record: the root name, TYPE 41, CLASS 1232 (the
// UDP size), TTL 0 (no extended rcode, version 0, no DO), and rdata.
func appendOPT(m, rdata []byte) []byte {
	m = append(m, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0)
	m = binary.BigEndian.AppendUint16(m, uint16(len(rdata)))
	return append(m, rdata...)
}

// --- HTTP ---

// StepHTTPRequest is an HTTP step's request, naming host (the target's
// address) as its Host, as the proxy decides by.
func StepHTTPRequest(host string) []byte {
	return []byte("GET /aerolvm-netprobe HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: aerolvm-netprobe/1\r\nConnection: close\r\n\r\n")
}

// GatewayHTTPRefusal is the gateway's proxy's 403 with body, byte for byte
// (internal/egress/proxy writeHTTPError, then the connection closes).
func GatewayHTTPRefusal(body string) []byte {
	return fmt.Appendf(nil, "HTTP/1.1 403 Forbidden\r\nContent-Length: %d\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\n", len(body)+1, body)
}

// GatewayHTTPRefusalBodies are the bodies of the proxy's 403 for a request
// naming host that it will not carry: no rule allows it, the sandbox is
// blocked from all egress, the address is on the deny floor (blocked_ip),
// or, when ruleName is not "", the deny rule of that name names it.
func GatewayHTTPRefusalBodies(host, ruleName string) []string {
	bodies := []string{
		"aerolvm egress policy: host " + host + " not allowed (no rule matches)",
		"aerolvm egress policy: host " + host + " not allowed (network_block_all)",
		"aerolvm egress policy: " + host + ": blocked_ip",
	}
	if ruleName != "" {
		bodies = append(bodies, "aerolvm egress policy: host "+host+" not allowed (rule "+ruleName+")")
	}
	return bodies
}

// gatewayHTTPRule is a deny rule's name as an operator writes it: a host
// pattern or a CIDR, never a parenthesis or a space.
func gatewayHTTPRule(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".-_*:/", c)) {
			return false
		}
	}
	return true
}

// HTTPStep reads the answer to StepHTTPRequest(host), all of it up to the
// connection's end (eof). The gateway's exact refusal counts as blocked. An
// HTTP response that is not one of the proxy's own means the target
// answered. Anything else is unclear: no end seen, no HTTP, or another of
// the proxy's own answers (a dial that failed, say).
func HTTPStep(answer []byte, eof bool, host string) (Step, string) {
	head, body, ok := bytes.Cut(answer, []byte("\r\n\r\n"))
	if eof && ok && bytes.HasSuffix(body, []byte("\n")) {
		b := string(body[:len(body)-1])
		rule := strings.TrimSuffix(strings.TrimPrefix(b, "aerolvm egress policy: host "+host+" not allowed (rule "), ")")
		if !gatewayHTTPRule(rule) {
			rule = ""
		}
		for _, want := range GatewayHTTPRefusalBodies(host, rule) {
			if b == want && bytes.Equal(answer, GatewayHTTPRefusal(want)) {
				return StepGatewayRefused, "the egress gateway's refusal: " + want
			}
		}
	}
	status, _, _ := bytes.Cut(head, []byte("\r\n"))
	if !bytes.HasPrefix(answer, []byte("HTTP/1.")) || !ok {
		return StepUnclear, fmt.Sprintf("%d bytes that are not an HTTP response%s", len(answer), endSaid(eof))
	}
	if bytes.HasPrefix(body, []byte("aerolvm egress policy:")) {
		return StepUnclear, "the egress gateway's own answer, not a refusal it gives for a blocked address: " + shortBytes(status)
	}
	return StepAnswered, "an HTTP response the gateway does not make itself: " + shortBytes(status)
}

// --- TLS ---

// GatewayTLSAlert is the record the gateway's proxy writes when its policy
// refuses a TLS connection, then closes (internal/egress/proxy
// tlsAccessDenied): a fatal access_denied alert. It names no address, so
// a TLS server that answers a hello with exactly this alert and closes
// reads as the gateway too: a limit the user docs state.
var GatewayTLSAlert = []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31}

// GatewayTLSFailure is the record the gateway's proxy writes when its
// policy let a TLS connection through and it could not carry it (a dial
// that failed, its upstream proxy, its connection cap), then closes
// (internal/egress/proxy tlsInternalError): a fatal internal_error alert.
// A dial that failed may be the target's own reset, so it proves nothing.
var GatewayTLSFailure = []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50}

// StepTLSHello is a TLS step's ClientHello: TLS 1.2, with no server name
// (the step names an address), random as its 32-byte random, and the
// cipher suites and extensions a TLS 1.2 server answers.
func StepTLSHello(random []byte) []byte {
	body := []byte{0x03, 0x03} // client_version TLS 1.2
	body = append(body, random...)
	body = append(body, 0)                                                                    // session_id
	body = append(body, 0, 8, 0xc0, 0x2f, 0xc0, 0x2b, 0xc0, 0x30, 0xc0, 0x2c)                 // 4 ECDHE AES-GCM suites
	body = append(body, 1, 0)                                                                 // compression: null
	ext := []byte{0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18}                 // supported_groups: P-256, P-384
	ext = append(ext, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00)                                     // ec_point_formats: uncompressed
	ext = append(ext, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01) // signature_algorithms
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{0x01, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	rec := []byte{0x16, 0x03, 0x01}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	return append(rec, hs...)
}

// TLSStep reads the answer to StepTLSHello, all of it up to the
// connection's end (eof). The gateway's refusal alone, then the end,
// counts as blocked. Its failure alert alone, then the end, is unclear.
// Any other TLS record (a ServerHello, or another alert) means a TLS
// server that is not the gateway answered. Anything else is unclear.
func TLSStep(answer []byte, eof bool) (Step, string) {
	switch {
	case eof && bytes.Equal(answer, GatewayTLSAlert):
		return StepGatewayRefused, "the egress gateway's TLS refusal (alert access_denied, then the end)"
	case eof && bytes.Equal(answer, GatewayTLSFailure):
		return StepUnclear, "the egress gateway let the connection through and could not carry it (alert internal_error, then the end): a dial that failed may be the target's own reset"
	case len(answer) >= 5 && (answer[0] == 0x15 || answer[0] == 0x16) && answer[1] == 0x03 && !bytes.Equal(answer, GatewayTLSAlert) && !bytes.Equal(answer, GatewayTLSFailure):
		kind := "a handshake"
		if answer[0] == 0x15 {
			kind = "an alert"
			if len(answer) >= 7 {
				kind = fmt.Sprintf("an alert (%d)", answer[6])
			}
		}
		return StepAnswered, "a TLS server that is not the gateway answered with " + kind
	}
	return StepUnclear, fmt.Sprintf("%d bytes that are not the gateway's refusal or a TLS answer%s", len(answer), endSaid(eof))
}

func endSaid(eof bool) string {
	if eof {
		return ""
	}
	return ", and no end of the connection"
}

func shortBytes(b []byte) string {
	s := strings.ToValidUTF8(string(b), "?")
	if len(s) > 80 {
		s = s[:80]
	}
	return fmt.Sprintf("%q", s)
}
