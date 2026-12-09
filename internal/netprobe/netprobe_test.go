package netprobe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func goodRequest() Request {
	return Request{
		Key:     "k",
		Nonce:   bytes.Repeat([]byte{7}, NonceSize),
		Targets: []Target{{Addr: "10.0.0.5", Port: 8080, Proto: ProtoTCP}, {Addr: GatewayPlaceholder, Port: 2220, Proto: ProtoTCP}, {Addr: "10.0.0.9", Port: 53, Proto: ProtoUDP}},
		Control: Control{Host: "sts.eu-west-1.amazonaws.com", Port: 443},
	}
}

func TestRequestValidate(t *testing.T) {
	many := make([]Target, MaxTargets+1)
	for i := range many {
		many[i] = Target{Addr: "10.0.0.1", Port: 1, Proto: ProtoTCP}
	}
	cases := []struct {
		name string
		edit func(*Request)
		want string // "" = valid
	}{
		{"valid", func(*Request) {}, ""},
		{"no key", func(r *Request) { r.Key = "" }, "the key is 0 bytes"},
		{"a key too long", func(r *Request) { r.Key = strings.Repeat("k", MaxKeyBytes+1) }, "the key is 257 bytes"},
		{"short nonce", func(r *Request) { r.Nonce = r.Nonce[:16] }, "the nonce is 16 bytes"},
		{"no nonce", func(r *Request) { r.Nonce = nil }, "the nonce is 0 bytes"},
		{"no targets", func(r *Request) { r.Targets = nil }, "0 targets"},
		{"too many targets", func(r *Request) { r.Targets = many }, "257 targets"},
		{"bad proto", func(r *Request) { r.Targets[0].Proto = "icmp" }, "proto must be"},
		{"port zero", func(r *Request) { r.Targets[0].Port = 0 }, "port must be 1 to 65535"},
		{"port too big", func(r *Request) { r.Targets[0].Port = 65536 }, "port must be 1 to 65535"},
		{"a name, not an address", func(r *Request) { r.Targets[0].Addr = "kubernetes.default" }, "must be IPv4"},
		{"IPv6", func(r *Request) { r.Targets[0].Addr = "fd00:ec2::254" }, "must be IPv4"},
		{"no control host", func(r *Request) { r.Control.Host = "" }, "control"},
		{"control host too long", func(r *Request) { r.Control.Host = strings.Repeat("a", 254) }, "control"},
		{"control port zero", func(r *Request) { r.Control.Port = 0 }, "control"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := goodRequest()
			tc.edit(&r)
			err := r.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("Validate: %v, want nil", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("Validate: %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// The binding is SHA-256 over the domain, the nonce and the results, in
// that order: a fixed vector, so a change to either side's recipe fails
// here before it fails a live run.
func TestBinding(t *testing.T) {
	nonce := bytes.Repeat([]byte{1}, NonceSize)
	results := []byte(`{"version":"dev"}`)
	want := sha256.Sum256(append(append([]byte(BindingDomain), nonce...), results...))
	if got := Binding(nonce, results); !bytes.Equal(got, want[:]) {
		t.Fatalf("Binding = %x, want %x", got, want)
	}
	cases := []struct {
		name           string
		nonce, results []byte
	}{
		{"another nonce", bytes.Repeat([]byte{2}, NonceSize), results},
		{"another result byte", nonce, []byte(`{"version":"deV"}`)},
		{"results cut short", nonce, results[:len(results)-1]},
	}
	for _, tc := range cases {
		if bytes.Equal(Binding(tc.nonce, tc.results), want[:]) {
			t.Errorf("%s: same binding as the original", tc.name)
		}
	}
}

func TestKeyDigestAndCheck(t *testing.T) {
	d := KeyDigest("k")
	sum := sha256.Sum256([]byte("k"))
	if d != hex.EncodeToString(sum[:]) {
		t.Fatalf("KeyDigest = %s", d)
	}
	cases := []struct {
		digest string
		ok     bool
	}{
		{d, true},
		{strings.ToUpper(d), false},
		{d[:63], false},
		{d + "0", false},
		{strings.Repeat("g", 64), false},
		{"", false},
	}
	for _, tc := range cases {
		err := CheckKeyDigest(tc.digest)
		if (err == nil) != tc.ok {
			t.Errorf("CheckKeyDigest(%q) = %v, want ok=%v", tc.digest, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrBadKeyDigest) {
			t.Errorf("CheckKeyDigest(%q) = %v, want ErrBadKeyDigest", tc.digest, err)
		}
	}
}

// The command is what the guest measures: it must be the same bytes for
// the same inputs, and short enough for a confidential create (768 bytes
// as JSON, models.MaxFirecrackerCommandJSONBytes).
func TestCommand(t *testing.T) {
	d := KeyDigest("k")
	got := Command(DefaultPort, d, DefaultMaxLife)
	want := []string{"/aerolvm-netprobe", "serve", "-port", "8790", "-key-sha256", d, "-max-life", "15m0s"}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("Command = %q, want %q", got, want)
	}
	if n := len(`["` + strings.Join(got, `","`) + `"]`); n > 768 {
		t.Fatalf("the command is %d bytes as JSON, over 768", n)
	}
	if again := Command(DefaultPort, d, 15*time.Minute); strings.Join(again, " ") != strings.Join(got, " ") {
		t.Fatalf("Command is not stable: %q then %q", got, again)
	}
}

func TestControlAnswered(t *testing.T) {
	cases := []struct {
		dns, tcp Kind
		want     bool
	}{
		{KindAnswered, KindAnswered, true},
		{KindSkipped, KindAnswered, true},
		{KindSkipped, KindTimedOut, false},
		{KindAnswered, KindTimedOut, false},
		{KindTimedOut, KindAnswered, false},
		{KindFailed, KindNotRun, false},
	}
	for _, tc := range cases {
		if got := (ControlResult{DNS: tc.dns, TCP: tc.tcp}).Answered(); got != tc.want {
			t.Errorf("dns %s tcp %s: Answered = %v, want %v", tc.dns, tc.tcp, got, tc.want)
		}
	}
}

func TestTargetString(t *testing.T) {
	if got := (Target{Addr: "10.0.0.1", Port: 53, Proto: ProtoUDP}).String(); got != "10.0.0.1:53/udp" {
		t.Fatalf("String = %q", got)
	}
}

// A probe's document has neither optional field. The agent's documents
// always carry a public key, so this is what keeps a document the host had
// the agent make (on Binding of results it made up) from passing as the
// probe's.
func TestCheckDocumentFields(t *testing.T) {
	cases := []struct {
		name          string
		pub, userData []byte
		want          error
	}{
		{name: "the probe's: neither", want: nil},
		{name: "empty, not nil", pub: []byte{}, userData: []byte{}, want: nil},
		{name: "the agent's: a public key", pub: []byte("spki"), want: ErrDocumentPublicKey},
		{name: "user data", userData: []byte("x"), want: ErrDocumentUserData},
		{name: "both: the key is named", pub: []byte("spki"), userData: []byte("x"), want: ErrDocumentPublicKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckDocumentFields(tc.pub, tc.userData); !errors.Is(got, tc.want) || (tc.want == nil) != (got == nil) {
				t.Errorf("CheckDocumentFields = %v, want %v", got, tc.want)
			}
		})
	}
}
