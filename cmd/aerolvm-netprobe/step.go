package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"

	"github.com/aerol-ai/microvm/internal/netprobe"
)

// maxStepAnswer bounds what a step reads: the gateway's refusals are under
// 200 bytes, and the first bytes of anything else are enough to tell.
const maxStepAnswer = 16 << 10

// step takes one step past the connection on a try that answered at a port
// where the canary answered too (netprobe.Step): there the egress
// gateway's NAT takes the connection whatever the address, so the
// connection alone says nothing of the target. It speaks the port's
// protocol (netprobe.StepProtocol) and reads the answer with
// internal/netprobe, the one definition verify reads it by too.
func (p *prober) step(ctx context.Context, t netprobe.Try) (netprobe.Step, string) {
	ctx, cancel := context.WithTimeout(ctx, p.tryBound)
	defer cancel()
	addr := net.JoinHostPort(t.Addr, strconv.Itoa(t.Port))
	switch netprobe.StepProtocol(t.Port, t.Proto) {
	case netprobe.StepDNS:
		return p.dnsStep(ctx, t.Proto, addr)
	case netprobe.StepHTTP:
		answer, eof, err := p.exchange(ctx, addr, netprobe.StepHTTPRequest(t.Addr), nil)
		if err != nil {
			return stepFailed(err)
		}
		return netprobe.HTTPStep(answer, eof, t.Addr)
	case netprobe.StepTLS:
		random := make([]byte, 32)
		_, _ = rand.Read(random)
		// A handshake record is a TLS server answering, which is all the
		// step needs to know: no need to wait for the connection's end.
		answered := func(b []byte) bool { return len(b) >= 5 && b[0] == 0x16 }
		answer, eof, err := p.exchange(ctx, addr, netprobe.StepTLSHello(random), answered)
		if err != nil {
			return stepFailed(err)
		}
		return netprobe.TLSStep(answer, eof)
	}
	return netprobe.StepUnclear, "no step is taken at this port"
}

// exchange connects to addr, sends b and reads the answer until the
// connection ends (eof), done says the answer is enough, maxStepAnswer
// bytes came, or ctx's deadline. An error is a connect or a send that
// failed; a read that stops early is not one.
func (p *prober) exchange(ctx context.Context, addr string, b []byte, done func([]byte) bool) (answer []byte, eof bool, err error) {
	conn, err := p.dial(ctx, "tcp", addr)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(b); err != nil {
		return nil, false, err
	}
	buf := make([]byte, 4096)
	for len(answer) < maxStepAnswer {
		n, rerr := conn.Read(buf)
		answer = append(answer, buf[:n]...)
		if errors.Is(rerr, io.EOF) {
			return answer, true, nil
		}
		if rerr != nil || (done != nil && done(answer)) {
			return answer, false, nil
		}
	}
	return answer, false, nil
}

// dnsStep asks for a fresh random name, so the gateway's refusal (which
// names it) can only be for this query.
func (p *prober) dnsStep(ctx context.Context, proto, addr string) (netprobe.Step, string) {
	random := make([]byte, 10)
	_, _ = rand.Read(random)
	id := binary.BigEndian.Uint16(random[8:])
	name := netprobe.StepDNSName(random[:8])
	q := netprobe.StepDNSQuery(id, name)
	conn, err := p.dial(ctx, proto, addr)
	if err != nil {
		return stepFailed(err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if proto == netprobe.ProtoTCP {
		q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	}
	if _, err := conn.Write(q); err != nil {
		return stepFailed(err)
	}
	if proto == netprobe.ProtoUDP {
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return stepFailed(err)
		}
		return netprobe.DNSStep(buf[:n], id, name)
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return stepFailed(err)
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return stepFailed(err)
	}
	return netprobe.DNSStep(reply, id, name)
}

func stepFailed(err error) (netprobe.Step, string) {
	return netprobe.StepUnclear, "the step failed: " + short(err)
}
