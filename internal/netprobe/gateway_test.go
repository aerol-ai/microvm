package netprobe

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestCanariesAndStepProtocol(t *testing.T) {
	got := []string{}
	for _, c := range Canaries() {
		got = append(got, c.String()+"="+StepProtocol(c.Port, c.Proto))
		if err := c.validate(); err != nil {
			t.Errorf("canary %s: %v", c, err)
		}
	}
	if want := "192.0.2.1:53/udp=dns 192.0.2.1:53/tcp=dns 192.0.2.1:80/tcp=http 192.0.2.1:443/tcp=tls"; strings.Join(got, " ") != want {
		t.Errorf("canaries %v, want %s", got, want)
	}
	for _, c := range []struct {
		port  int
		proto string
	}{{80, ProtoUDP}, {443, ProtoUDP}, {8080, ProtoTCP}, {53, "sctp"}} {
		if p := StepProtocol(c.port, c.proto); p != "" {
			t.Errorf("StepProtocol(%d, %s) = %q, want none", c.port, c.proto, p)
		}
	}
}

// The DNS refusal is the gateway's only if every byte is: a reply that
// names another query, another rcode, or another text is not.
func TestDNSStep(t *testing.T) {
	const id = 0x1234
	name := StepDNSName([]byte{0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3})
	if name != "deadbeef00010203.aerolvm-netprobe.invalid" {
		t.Fatalf("name %q", name)
	}
	refusal := GatewayDNSRefusal(id, name)
	q := StepDNSQuery(id, name)
	// The query: one question, recursion desired, an OPT record.
	if binary.BigEndian.Uint16(q) != id || q[2] != 0x01 || q[3] != 0 || binary.BigEndian.Uint16(q[4:]) != 1 || binary.BigEndian.Uint16(q[10:]) != 1 {
		t.Fatalf("query header %x", q[:12])
	}
	edit := func(b []byte, i int, v byte) []byte { b = bytes.Clone(b); b[i] = v; return b }
	other := GatewayDNSRefusal(id, StepDNSName([]byte{9, 9, 9, 9, 9, 9, 9, 9}))
	plainNX := append(dnsHeader(id, 0x8183, 1, 0, 0), q[12:len(q)-11]...)
	cases := []struct {
		name  string
		reply []byte
		want  Step
		says  string
	}{
		{"the gateway's refusal", refusal, StepGatewayRefused, "the egress gateway's DNS refusal of " + name},
		{"another query's refusal", other, StepUnclear, "not the gateway's refusal"},
		{"another ID", edit(refusal, 1, 0x35), StepUnclear, "not a DNS reply to the step's query"},
		{"another rcode", edit(refusal, 3, 0x82), StepUnclear, "rcode 2"},
		{"another EDE code", edit(refusal, len(refusal)-len(name)-24, 16), StepUnclear, "not the gateway's refusal"},
		{"one byte more", append(bytes.Clone(refusal), 0), StepUnclear, "not the gateway's refusal"},
		{"NXDOMAIN with no EDE (a real resolver)", plainNX, StepUnclear, "rcode 3"},
		{"not DNS", []byte("hello"), StepUnclear, "5 bytes that are not a DNS reply"},
	}
	for _, tc := range cases {
		if step, said := DNSStep(tc.reply, id, name); step != tc.want || !strings.Contains(said, tc.says) {
			t.Errorf("%s: %s: %s", tc.name, step, said)
		}
	}
	// The EDE's text names the query.
	if !bytes.HasSuffix(refusal, []byte("aerolvm egress policy: "+name+" not allowed")) {
		t.Errorf("refusal %q", refusal)
	}
}

func TestHTTPStep(t *testing.T) {
	const host = "10.0.3.3"
	req := string(StepHTTPRequest(host))
	if req != "GET /aerolvm-netprobe HTTP/1.1\r\nHost: 10.0.3.3\r\nUser-Agent: aerolvm-netprobe/1\r\nConnection: close\r\n\r\n" {
		t.Fatalf("request %q", req)
	}
	deny := "aerolvm egress policy: host 10.0.3.3 not allowed (no rule matches)"
	refusal := GatewayHTTPRefusal(deny)
	cases := []struct {
		name   string
		answer []byte
		eof    bool
		want   Step
		says   string
	}{
		{"no rule allows it", refusal, true, StepGatewayRefused, "the egress gateway's refusal: " + deny},
		{"blocked from all egress", GatewayHTTPRefusal("aerolvm egress policy: host 10.0.3.3 not allowed (network_block_all)"), true, StepGatewayRefused, "network_block_all"},
		{"the deny floor", GatewayHTTPRefusal("aerolvm egress policy: 10.0.3.3: blocked_ip"), true, StepGatewayRefused, "blocked_ip"},
		{"a named deny rule", GatewayHTTPRefusal("aerolvm egress policy: host 10.0.3.3 not allowed (rule 10.0.0.0/8)"), true, StepGatewayRefused, "rule 10.0.0.0/8"},
		// Look-alikes: the same words, one thing off.
		{"another host's refusal", GatewayHTTPRefusal("aerolvm egress policy: host 10.0.3.4 not allowed (no rule matches)"), true, StepUnclear, "the egress gateway's own answer"},
		{"no end of the connection", refusal, false, StepUnclear, "the egress gateway's own answer"},
		{"another header", bytes.Replace(refusal, []byte("Connection: close"), []byte("Connection: keep-alive"), 1), true, StepUnclear, "the egress gateway's own answer"},
		{"another Content-Length", bytes.Replace(refusal, []byte("Content-Length: 67"), []byte("Content-Length: 68"), 1), true, StepUnclear, "the egress gateway's own answer"},
		{"a rule name with a space", GatewayHTTPRefusal("aerolvm egress policy: host 10.0.3.3 not allowed (rule a b)"), true, StepUnclear, "the egress gateway's own answer"},
		{"one byte more", append(bytes.Clone(refusal), 'x'), true, StepUnclear, "the egress gateway's own answer"},
		{"the proxy's dial that failed", GatewayHTTPRefusal("aerolvm egress policy: 10.0.3.3: dial_failed"), true, StepUnclear, "the egress gateway's own answer"},
		// The target's own answers.
		{"a 200", []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), true, StepAnswered, `"HTTP/1.1 200 OK"`},
		{"a 403 of the target's", []byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nforbidden"), true, StepAnswered, "an HTTP response the gateway does not make itself"},
		{"a response cut short", []byte("HTTP/1.1 200 OK\r\nContent-Le"), false, StepUnclear, "not an HTTP response, and no end of the connection"},
		{"not HTTP", []byte("SSH-2.0-OpenSSH\r\n"), true, StepUnclear, "not an HTTP response"},
		{"nothing", nil, true, StepUnclear, "0 bytes"},
	}
	for _, tc := range cases {
		if step, said := HTTPStep(tc.answer, tc.eof, host); step != tc.want || !strings.Contains(said, tc.says) {
			t.Errorf("%s: %s: %s", tc.name, step, said)
		}
	}
	if gatewayHTTPRule(strings.Repeat("a", 256)) || gatewayHTTPRule("") || !gatewayHTTPRule("*.example.com") {
		t.Error("gatewayHTTPRule")
	}
	if long := shortBytes(bytes.Repeat([]byte("x"), 100)); len(long) != 82 {
		t.Errorf("shortBytes = %d chars", len(long))
	}
}

func TestTLSStep(t *testing.T) {
	random := bytes.Repeat([]byte{7}, 32)
	hello := StepTLSHello(random)
	// A handshake record whose lengths add up, carrying a ClientHello with
	// no server name.
	if hello[0] != 0x16 || int(binary.BigEndian.Uint16(hello[3:])) != len(hello)-5 || hello[5] != 0x01 ||
		int(hello[6])<<16|int(hello[7])<<8|int(hello[8]) != len(hello)-9 || !bytes.Contains(hello, random) || bytes.Contains(hello, []byte{0x00, 0x00, 0x00}) {
		t.Fatalf("hello %x", hello)
	}
	alert := GatewayTLSAlert
	cases := []struct {
		name   string
		answer []byte
		eof    bool
		want   Step
		says   string
	}{
		{"the gateway's alert, then the end", alert, true, StepGatewayRefused, "alert access_denied, then the end"},
		{"the alert, no end", alert, false, StepUnclear, "no end of the connection"},
		{"the gateway's failure alert, then the end", GatewayTLSFailure, true, StepUnclear, "could not carry it (alert internal_error, then the end)"},
		{"the failure alert, no end", GatewayTLSFailure, false, StepUnclear, "no end of the connection"},
		{"the failure alert, then more", append(bytes.Clone(GatewayTLSFailure), 0x16), true, StepAnswered, "an alert (80)"},
		{"the alert, then more", append(bytes.Clone(alert), 0x16, 0x03, 0x03), true, StepAnswered, "an alert (49)"},
		{"another alert", []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}, true, StepAnswered, "an alert (40)"},
		{"a server hello", []byte{0x16, 0x03, 0x03, 0x00, 0x40, 0x02}, false, StepAnswered, "a handshake"},
		{"a short alert", []byte{0x15, 0x03, 0x03, 0x00, 0x02}, true, StepAnswered, "an alert"},
		{"not TLS", []byte("HTTP/1.1 400 Bad Request\r\n"), true, StepUnclear, "not the gateway's refusal or a TLS answer"},
		{"nothing", nil, true, StepUnclear, "0 bytes"},
	}
	for _, tc := range cases {
		if step, said := TLSStep(tc.answer, tc.eof); step != tc.want || !strings.Contains(said, tc.says) {
			t.Errorf("%s: %s: %s", tc.name, step, said)
		}
	}
}
