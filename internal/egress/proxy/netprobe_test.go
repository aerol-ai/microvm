package proxy

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/netprobe"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
)

// The network probe of `aerolvm k8s verify --sealed-probe`
// (cmd/aerolvm-netprobe, internal/netprobe) takes one step past the
// connection on the ports this proxy takes for itself, and counts a target
// as blocked only on this proxy's own refusal, byte for byte. These tests
// send the probe's own request and ClientHello through the proxy, and hold
// the probe's copy of each refusal to what the proxy writes. If a refusal
// here changes, they fail, and internal/netprobe/gateway.go must follow.
func TestNetprobeReadsTheProxysRefusals(t *testing.T) {
	// exchange sends b and reads all of the answer, up to the end.
	exchange := func(t *testing.T, addr string, b []byte) ([]byte, bool) {
		t.Helper()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(io.LimitReader(c, 64<<10))
		return got, err == nil
	}
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	const host = "10.0.3.3"

	t.Run("http: no rule allows the address", func(t *testing.T) {
		r := newRig(t, 80, allowSpec("pypi.org"), Config{})
		got, eof := exchange(t, r.addr, netprobe.StepHTTPRequest(host))
		if !bytes.Equal(got, netprobe.GatewayHTTPRefusal(egresspolicy.DenyMessage(host, ""))) {
			t.Fatalf("the proxy wrote %q, the probe expects %q", got, netprobe.GatewayHTTPRefusal(egresspolicy.DenyMessage(host, "")))
		}
		if step, said := netprobe.HTTPStep(got, eof, host); step != netprobe.StepGatewayRefused {
			t.Fatalf("%s: %s", step, said)
		}
	})
	t.Run("http: the address on the deny floor, in deny-list mode", func(t *testing.T) {
		r := newRig(t, 80, egress.Spec{ID: "sb", DenyOut: []string{"203.0.113.0/24"}}, Config{})
		got, eof := exchange(t, r.addr, netprobe.StepHTTPRequest(host))
		if step, said := netprobe.HTTPStep(got, eof, host); step != netprobe.StepGatewayRefused {
			t.Fatalf("%s: %s (the proxy wrote %q)", step, said, got)
		}
	})
	t.Run("http: an answer the proxy carries is the target's", func(t *testing.T) {
		r := newRig(t, 80, allowSpec("pypi.org"), Config{})
		r.dialer.resolve["pypi.org"] = "151.101.0.223"
		r.dialer.backend["pypi.org"] = httpBackend(t)
		got, eof := exchange(t, r.addr, netprobe.StepHTTPRequest("pypi.org"))
		if step, said := netprobe.HTTPStep(got, eof, "pypi.org"); step != netprobe.StepAnswered {
			t.Fatalf("%s: %s (the proxy wrote %q)", step, said, got)
		}
	})
	t.Run("http: a dial that failed proves nothing", func(t *testing.T) {
		r := newRig(t, 80, allowSpec("dead.example"), Config{})
		r.dialer.resolve["dead.example"] = "198.51.100.9"
		got, eof := exchange(t, r.addr, netprobe.StepHTTPRequest("dead.example"))
		if step, said := netprobe.HTTPStep(got, eof, "dead.example"); step != netprobe.StepUnclear {
			t.Fatalf("%s: %s (the proxy wrote %q)", step, said, got)
		}
	})
	t.Run("tls: no rule allows a hello with no name", func(t *testing.T) {
		r := newRig(t, 443, allowSpec("pypi.org"), Config{HelloTimeout: 500 * time.Millisecond})
		got, eof := exchange(t, r.addr, netprobe.StepTLSHello(random))
		if step, said := netprobe.TLSStep(got, eof); step != netprobe.StepGatewayRefused {
			t.Fatalf("%s: %s (the proxy wrote %x)", step, said, got)
		}
	})
	// Deny-list mode lets a hello with no name through, and the proxy dials
	// the original address itself. A dial that fails is not a refusal: it
	// may be the target's own reset.
	t.Run("tls: a dial that failed proves nothing", func(t *testing.T) {
		r := newRig(t, 443, egress.Spec{ID: "sb", DenyOut: []string{"203.0.113.0/24"}}, Config{HelloTimeout: 500 * time.Millisecond})
		got, eof := exchange(t, r.addr, netprobe.StepTLSHello(random))
		if !bytes.Equal(got, netprobe.GatewayTLSFailure) {
			t.Fatalf("the proxy wrote %x, the probe expects its failure alert %x", got, netprobe.GatewayTLSFailure)
		}
		if step, said := netprobe.TLSStep(got, eof); step != netprobe.StepUnclear {
			t.Fatalf("%s: %s", step, said)
		}
		if d := r.last(); d.Reason != ReasonDialFailed {
			t.Fatalf("decision %+v, want a failed dial", d)
		}
	})
	t.Run("tls: an answer the proxy carries is the target's", func(t *testing.T) {
		r := newRig(t, 443, egress.Spec{ID: "sb", DenyOut: []string{"203.0.113.0/24"}}, Config{HelloTimeout: 500 * time.Millisecond})
		r.dialer.backend["93.184.216.34"] = tlsBackend(t)
		got, eof := exchange(t, r.addr, netprobe.StepTLSHello(random))
		if step, said := netprobe.TLSStep(got, eof); step != netprobe.StepAnswered {
			t.Fatalf("%s: %s (the proxy carried %x)", step, said, got)
		}
	})

	// Each body the probe knows, as this proxy writes it.
	if !bytes.Equal(tlsAccessDenied, netprobe.GatewayTLSAlert) {
		t.Errorf("the proxy's TLS refusal is %x, the probe expects %x", tlsAccessDenied, netprobe.GatewayTLSAlert)
	}
	if !bytes.Equal(tlsInternalError, netprobe.GatewayTLSFailure) {
		t.Errorf("the proxy's TLS failure is %x, the probe expects %x", tlsInternalError, netprobe.GatewayTLSFailure)
	}
	// Only a refusal by policy writes the bytes the probe counts as
	// blocked. A connection the policy let through and the proxy could not
	// carry writes the failure alert, which the probe reads as unclear.
	// Every reason this package declares is in one of the two lists, so a
	// new reason cannot fall to access_denied (the bytes the probe counts as
	// blocked) without someone deciding it is a refusal by policy.
	refusals := []string{ReasonNoSNI, ReasonSNINotAllowed, ReasonHostNotAllowed, ReasonBlockedIP, ReasonBlocked,
		ReasonBinaryNotAllowed, ReasonBinaryUnknown, ReasonRuleDenied, ReasonPathNotCanonical, ReasonUnknownSource, ReasonBadRequest,
		ReasonHostMismatch, ReasonBodyTooLarge, ReasonSecretMissing}
	failures := []string{ReasonDialFailed, ReasonUpstreamProxy, ReasonConnCap, ReasonInspectUnavailable}
	for name, value := range proxyReasons(t) {
		if slices.Contains(refusals, value) == slices.Contains(failures, value) {
			t.Errorf("%s (%q) must be in exactly one list: a refusal by policy, or a connection the proxy could not carry", name, value)
		}
	}
	for _, reason := range refusals {
		if !bytes.Equal(tlsAlertFor(reason), tlsAccessDenied) {
			t.Errorf("a refusal by policy (%s) writes %x, want access_denied", reason, tlsAlertFor(reason))
		}
	}
	for _, reason := range failures {
		if got := tlsAlertFor(reason); !bytes.Equal(got, tlsInternalError) {
			t.Errorf("a connection the proxy could not carry (%s) writes %x, want internal_error", reason, got)
		}
		if step, _ := netprobe.TLSStep(tlsAlertFor(reason), true); step == netprobe.StepGatewayRefused {
			t.Errorf("the probe reads a failure (%s) as a refusal", reason)
		}
	}
	// HTTP's answers for a connection the policy let through and the proxy
	// could not carry are its own, but never a refusal the probe counts.
	for _, a := range []struct {
		status int
		body   string
	}{
		{http.StatusBadGateway, fmt.Sprintf("aerolvm egress policy: %s: %s", host, ReasonDialFailed)},
		{http.StatusBadGateway, fmt.Sprintf("aerolvm egress policy: %s: %s", host, ReasonUpstreamProxy)},
		{http.StatusTooManyRequests, "aerolvm egress policy: connection cap reached for this sandbox"},
	} {
		a1, b1 := net.Pipe()
		go func() { writeHTTPError(a1, a.status, a.body); _ = a1.Close() }()
		got, _ := io.ReadAll(b1)
		if step, said := netprobe.HTTPStep(got, true, host); step != netprobe.StepUnclear {
			t.Errorf("%d %q: %s: %s", a.status, a.body, step, said)
		}
	}
	want := []string{
		egresspolicy.DenyMessage(host, ""),
		egresspolicy.DenyMessage(host, egresspolicy.RuleBlockAll),
		fmt.Sprintf("aerolvm egress policy: %s: %s", host, ReasonBlockedIP),
		egresspolicy.DenyMessage(host, "deny-pods"),
	}
	if got := netprobe.GatewayHTTPRefusalBodies(host, "deny-pods"); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the probe knows the bodies %q, the proxy writes %q", got, want)
	}
	for _, body := range want {
		a, b := net.Pipe()
		go func() { writeHTTPError(a, http.StatusForbidden, body); _ = a.Close() }()
		got, _ := io.ReadAll(b)
		if !bytes.Equal(got, netprobe.GatewayHTTPRefusal(body)) {
			t.Errorf("the proxy wrote %q, the probe expects %q", got, netprobe.GatewayHTTPRefusal(body))
		}
	}
}

// proxyReasons is every Reason constant this package's code declares, by
// name, with its value: read from the source, so a new one is in it.
func proxyReasons(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if !strings.HasPrefix(n.Name, "Reason") || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Fatalf("%s is not a string literal: list it by hand", n.Name)
					}
					v, _ := strconv.Unquote(lit.Value)
					out[n.Name] = v
				}
			}
		}
	}
	if len(out) < 10 {
		t.Fatalf("found %d Reason constants: the parse missed them", len(out))
	}
	return out
}
