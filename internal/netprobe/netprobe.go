// Package netprobe is what the network probe program (cmd/aerolvm-netprobe)
// and `aerolvm k8s verify` agree on: the program's command line, its HTTP
// request and answer, the kinds of try, and how the results are bound to
// the attestation document that vouches for them.
//
// The program runs inside a sealed confidential sandbox, where the host can
// run no command (cmd/toolboxd sealedRoute). So verify cannot exec a probe
// there, as it does in every other sandbox. Instead the sandbox's own
// program is the probe: the guest measures its command into PCR16, it
// serves one run on a port that verify reads through the toolbox port
// proxy, and it asks the guest's Nitro Security Module for a document whose
// nonce is Binding(verify's nonce, the results). The answer comes back
// through the host, but the host cannot change a byte of it without
// breaking that nonce: AWS's hardware signs the document.
//
// The host CAN get the same guest to make a document on a nonce of its own
// choosing, so the binding alone proves nothing. The guest's agent attests
// any nonce the host sends (cmd/toolboxd POST /admin/identity/attest, which
// the host may call with the toolbox token), and before the hand-off the
// guest's init does too (cmd/aerolvm-guest-init ATTEST). A host could
// compute Binding(nonce, made-up results) and have it signed. What tells
// the probe's document apart is CheckDocumentFields and PCR20. The agent's
// documents always carry the public key it made for its token. The init's
// are made before the hand-off, so they never show PCR20's hand-off value,
// and it answers the host no more once it has started the agent. After the
// hand-off, the only code that can ask the NSM for a document with no
// public key is the sandbox's own program, which PCR16 names: the probe.
//
// Both sides import the standard library only from here, so the program
// stays small and the CLI takes nothing new.
package netprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"
)

// The program's fixed facts. ProgramPath is where its image puts it
// (packaging/images/netprobe.Dockerfile), named in the measured command.
const (
	ProgramPath = "/aerolvm-netprobe"
	// DefaultPort is the port verify asks for: not the toolbox's (2280), and
	// unlikely to be anything else in a VM that runs nothing but the probe.
	DefaultPort = 8790
	// MaxKeyBytes bounds a run's key.
	MaxKeyBytes = 256
	// GatewayPlaceholder in a target's address stands for the guest's own
	// default gateway: the host's end of its TAP, which only the guest
	// knows. The program puts the real address in the results.
	GatewayPlaceholder = "@gateway"
	// AgentPath is the agent the guest's init wrote (cmd/aerolvm-guest-init
	// agentPath). The program reports its SHA-256, so verify can rebuild
	// PCR16, which names it.
	AgentPath = "/usr/local/bin/toolboxd"
	// BindingDomain starts every binding, so a probe's document can never
	// be taken for one made for another purpose.
	BindingDomain = "aerolvm-netprobe/1"
)

// Bounds on one run. ConnectTimeout is how long a TCP try waits for its
// connect: the same 3 s verify's other probes give nc (k8sCrossConnectTimeout),
// so a timeout means the same thing in every probe. TryBound stops any one
// try whatever it waits on. DNSTimeout bounds a DNS query and the control's
// lookup.
const (
	ConnectTimeout = 3 * time.Second
	DNSTimeout     = 5 * time.Second
	TryBound       = 8 * time.Second
	// NonceSize is the only nonce length taken: fixed, so a binding's
	// input splits one way only.
	NonceSize = 32
	// MaxTargets bounds one run's tries, which all run at once.
	MaxTargets = 256
	// MaxRequestBytes bounds a run's request body.
	MaxRequestBytes = 64 << 10
	// DefaultMaxLife is how long the program waits for its one run before
	// it exits by itself, so a probe whose verify died ends anyway.
	DefaultMaxLife = 15 * time.Minute
)

// The protocols a target names.
const (
	ProtoTCP = "tcp"
	// ProtoUDP is a DNS query over UDP: a reply of any kind means the
	// packets got through.
	ProtoUDP = "udp"
)

// Kind is how one try ended.
type Kind string

const (
	// KindAnswered: a TCP connection made, or a datagram back. The packets
	// got through.
	KindAnswered Kind = "answered"
	// KindRefused: the connection was refused (a TCP reset, or an ICMP
	// port unreachable for UDP). Something answered with a refusal: the
	// target, or a network that rejects instead of dropping. It proves
	// neither way.
	KindRefused Kind = "refused"
	// KindTimedOut: no answer within the try's timeout. The packets were
	// dropped.
	KindTimedOut Kind = "timed_out"
	// KindFailed: another error before the timeout, such as an ICMP host
	// unreachable.
	KindFailed Kind = "failed"
	// KindNotRun: the try could not be made (no gateway for a
	// GatewayPlaceholder target, say).
	KindNotRun Kind = "not_run"
	// KindSkipped is the control's lookup when it names an address, which
	// needs none.
	KindSkipped Kind = "skipped"
)

// Target is one address to try.
type Target struct {
	// Addr is an IPv4 address, or GatewayPlaceholder.
	Addr  string `json:"addr"`
	Port  int    `json:"port"`
	Proto string `json:"proto"`
}

func (t Target) String() string { return fmt.Sprintf("%s:%d/%s", t.Addr, t.Port, t.Proto) }

// Control is the target that must answer: a name the guest's resolver
// must resolve, and a TCP port on it that must take a connection. When it
// does not, a timeout elsewhere may be the probe's own dead network, so
// nothing is proven.
type Control struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// Request is the body of POST /run.
type Request struct {
	// Key is the run's key; the command carries its SHA-256 (KeyDigest).
	// It rides in the body, not a header: the SDKs' toolbox request sets
	// no header of its own (the API's proxy replaces Authorization with
	// the toolbox token), and a query string would land in access logs.
	Key string `json:"key"`
	// Nonce is verify's, fresh for this run: NonceSize bytes.
	Nonce   []byte   `json:"nonce"`
	Targets []Target `json:"targets"`
	Control Control  `json:"control"`
}

// Validate refuses a request the program would not run. Addresses are
// IPv4 literals only, so a key holder cannot turn the probe into a name
// resolver for anything but the control.
func (r Request) Validate() error {
	if r.Key == "" || len(r.Key) > MaxKeyBytes {
		return fmt.Errorf("the key is %d bytes: give 1 to %d", len(r.Key), MaxKeyBytes)
	}
	if len(r.Nonce) != NonceSize {
		return fmt.Errorf("the nonce is %d bytes, not %d", len(r.Nonce), NonceSize)
	}
	if len(r.Targets) == 0 || len(r.Targets) > MaxTargets {
		return fmt.Errorf("%d targets: give 1 to %d", len(r.Targets), MaxTargets)
	}
	for _, t := range r.Targets {
		if err := t.validate(); err != nil {
			return err
		}
	}
	if r.Control.Host == "" || len(r.Control.Host) > 253 || !validPort(r.Control.Port) {
		return fmt.Errorf("control %q port %d: a host name and a port from 1 to 65535", r.Control.Host, r.Control.Port)
	}
	return nil
}

func (t Target) validate() error {
	if t.Proto != ProtoTCP && t.Proto != ProtoUDP {
		return fmt.Errorf("target %s: proto must be %s or %s", t, ProtoTCP, ProtoUDP)
	}
	if !validPort(t.Port) {
		return fmt.Errorf("target %s: port must be 1 to 65535", t)
	}
	if t.Addr == GatewayPlaceholder {
		return nil
	}
	if a, err := netip.ParseAddr(t.Addr); err != nil || !a.Is4() {
		return fmt.Errorf("target %s: the address must be IPv4 or %s", t, GatewayPlaceholder)
	}
	return nil
}

func validPort(p int) bool { return p > 0 && p <= 65535 }

// Try is one target's outcome, as tried: Addr is the real address when the
// request named GatewayPlaceholder.
type Try struct {
	Target
	// Asked is the address the request named, when it was not Addr.
	Asked  string `json:"asked,omitempty"`
	Kind   Kind   `json:"kind"`
	Millis int64  `json:"ms"`
	// Said is the error or the reply, in a few words.
	Said string `json:"said,omitempty"`
	// Step is the step past the connection (gateway.go), taken only on a
	// try that answered at a port where the canary answered too; StepSaid
	// says what it found.
	Step     Step   `json:"step,omitempty"`
	StepSaid string `json:"step_said,omitempty"`
}

// ControlResult is the control's outcome: its lookup, then its connect.
type ControlResult struct {
	Control
	Resolved []string `json:"resolved,omitempty"`
	DNS      Kind     `json:"dns"`
	TCP      Kind     `json:"tcp"`
	Said     string   `json:"said,omitempty"`
}

// Answered reports a control that did its job: its name resolved (or it
// named an address) and its port took a connection.
func (c ControlResult) Answered() bool {
	return (c.DNS == KindAnswered || c.DNS == KindSkipped) && c.TCP == KindAnswered
}

// Self is what the guest saw of itself.
type Self struct {
	// Address is the guest's own IPv4 address, the one the sealed agent's
	// proxy dials.
	Address  string `json:"address,omitempty"`
	Gateway  string `json:"gateway,omitempty"`
	Resolver string `json:"resolver,omitempty"`
	// AgentSHA256 is "sha256:<hex>" of AgentPath, or "" when it is not
	// there (not a confidential guest).
	AgentSHA256 string `json:"agent_sha256,omitempty"`
	Port        int    `json:"port"`
}

// Results are what the program found. The program sends them as the exact
// bytes it bound to its document; verify reads those bytes, never a copy
// marshalled again.
type Results struct {
	Version string        `json:"version"`
	Self    Self          `json:"self"`
	Control ControlResult `json:"control"`
	Tries   []Try         `json:"tries"`
}

// Answer is POST /run's answer. Results are the bytes Binding took.
// Document is the guest's attestation document (the COSE_Sign1 the NSM
// gave) on Binding(nonce, Results); empty when the NSM gave none, and then
// NoDocument says why: verify proves nothing from such an answer.
type Answer struct {
	Results    []byte `json:"results"`
	Document   []byte `json:"document,omitempty"`
	NoDocument string `json:"no_document,omitempty"`
}

// Binding is the nonce the program asks the NSM for: SHA-256 of
// BindingDomain, verify's nonce (NonceSize bytes) and the results' bytes.
// The NSM puts it in the document as it is, so a document carries it only
// if it was made for exactly these results, after verify sent this nonce.
func Binding(nonce, results []byte) []byte {
	h := sha256.New()
	h.Write([]byte(BindingDomain))
	h.Write(nonce)
	h.Write(results)
	return h.Sum(nil)
}

// The ways a document's own fields show it is not the probe's.
var (
	ErrDocumentPublicKey = errors.New("the document carries a public key: the probe asks for none, and the guest's agent puts one in every document it makes on a nonce the host sends")
	ErrDocumentUserData  = errors.New("the document carries user data: the probe asks for none")
)

// CheckDocumentFields is the rule for a probe's document: its request's
// optional fields, public_key and user_data, are both empty (the program
// asks the NSM with neither; cmd/aerolvm-netprobe attestNSM). verify takes
// a document only if this passes, after the document checks out (see the
// package comment for why). Both sides use this one rule.
func CheckDocumentFields(publicKey, userData []byte) error {
	if len(publicKey) != 0 {
		return ErrDocumentPublicKey
	}
	if len(userData) != 0 {
		return ErrDocumentUserData
	}
	return nil
}

// KeyDigest is the SHA-256 of a run's key, in lower-case hex: what the
// command carries. The key itself travels only in a run's body
// (Request.Key).
func KeyDigest(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// Command is the program's command line for a create's container_command:
// the program, "serve", its port, its key's digest and how long it waits
// for a run. The guest measures exactly this (PCR16 cmd=), so verify
// rebuilds PCR16 from the same call.
func Command(port int, keyDigest string, maxLife time.Duration) []string {
	return []string{ProgramPath, "serve", "-port", strconv.Itoa(port), "-key-sha256", keyDigest, "-max-life", maxLife.String()}
}

// ErrBadKeyDigest is a -key-sha256 that is not 64 lower-case hex digits.
var ErrBadKeyDigest = errors.New("the key digest must be 64 lower-case hex digits (SHA-256)")

// CheckKeyDigest refuses a digest Command must not carry.
func CheckKeyDigest(d string) error {
	if len(d) != 2*sha256.Size {
		return ErrBadKeyDigest
	}
	for _, c := range d {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ErrBadKeyDigest
		}
	}
	return nil
}
