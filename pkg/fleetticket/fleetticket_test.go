package fleetticket

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/signing"
)

var t0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func testKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func keySet(t *testing.T, pubs ...ed25519.PrivateKey) signing.KeySet {
	t.Helper()
	var keys []crypto.PublicKey
	for _, p := range pubs {
		keys = append(keys, p.Public())
	}
	ks, err := signing.NewKeySet(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// sample is a ticket with every field set.
func sample() Ticket {
	return Ticket{
		ID:         [IDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		IssuedAt:   t0,
		ExpiresAt:  t0.Add(MaxLife),
		Cell:       "use1-acme-7",
		Action:     "node.drain",
		Method:     http.MethodPost,
		Path:       "/v1/cluster/nodes/w-1/drain",
		BodySHA256: sha256.Sum256(nil),
		Actor:      "Ana Lima <ana@aerol.ai>",
		Reason:     "kernel patch, change CHG-42",
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	longest := sample()
	longest.Cell = strings.Repeat("c", MaxCellLen)
	longest.Action = "a" + strings.Repeat(".", MaxActionLen-1)
	longest.Method = strings.Repeat("M", MaxMethodLen)
	longest.Path = "/" + strings.Repeat("p", MaxPathLen-1)
	longest.Actor = strings.Repeat("é", MaxActorLen/2)
	longest.Reason = strings.Repeat("r", MaxReasonLen)
	shortest := sample()
	shortest.Cell, shortest.Action, shortest.Method, shortest.Path, shortest.Actor, shortest.Reason = "c", "a", "M", "/", "a", "r"
	// A time before 1970 is still a signed number of seconds.
	shortest.IssuedAt, shortest.ExpiresAt = time.Unix(-100, 0).UTC(), time.Unix(-40, 0).UTC()
	for _, tc := range []struct {
		name string
		t    Ticket
	}{{"usual", sample()}, {"longest", longest}, {"shortest", shortest}} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Encode(tc.t)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decode(b)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.t {
				t.Fatalf("Decode(Encode) = %+v, want %+v", got, tc.t)
			}
		})
	}
	b, err := Encode(longest)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != maxPayloadSize || maxPayloadSize > signing.MaxPayloadSize || maxPayloadSize != 3416 {
		t.Fatalf("longest payload %d bytes (max %d, signing allows %d; the package doc says 3,416)", len(b), maxPayloadSize, signing.MaxPayloadSize)
	}
	// The longest ticket signs and reads back: one KMS call is enough.
	priv := testKey(1)
	bearer, err := Sign(priv, longest)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := Parse(keySet(t, priv), bearer); err != nil || got != longest {
		t.Fatalf("Parse(longest) = %v", err)
	}
}

// Encode refuses each field out of its range, and names the field.
func TestEncodeRefusesBadFields(t *testing.T) {
	for _, tc := range []struct {
		field string
		set   func(*Ticket)
	}{
		{"cell", func(t *Ticket) { t.Cell = "" }},
		{"cell", func(t *Ticket) { t.Cell = strings.Repeat("c", MaxCellLen+1) }},
		{"cell", func(t *Ticket) { t.Cell = "Use1" }},
		{"cell", func(t *Ticket) { t.Cell = "use1.acme" }},
		{"action", func(t *Ticket) { t.Action = "" }},
		{"action", func(t *Ticket) { t.Action = "1node" }},
		{"action", func(t *Ticket) { t.Action = "node drain" }},
		{"action", func(t *Ticket) { t.Action = "a" + strings.Repeat("b", MaxActionLen) }},
		{"method", func(t *Ticket) { t.Method = "" }},
		{"method", func(t *Ticket) { t.Method = "post" }},
		{"method", func(t *Ticket) { t.Method = strings.Repeat("P", MaxMethodLen+1) }},
		{"path", func(t *Ticket) { t.Path = "" }},
		{"path", func(t *Ticket) { t.Path = "v1/cluster" }},
		{"path", func(t *Ticket) { t.Path = "/v1/a b" }},
		{"path", func(t *Ticket) { t.Path = "/v1/\x7f" }},
		{"path", func(t *Ticket) { t.Path = "/v1/é" }},
		{"path", func(t *Ticket) { t.Path = "/" + strings.Repeat("p", MaxPathLen) }},
		{"actor", func(t *Ticket) { t.Actor = "" }},
		{"actor", func(t *Ticket) { t.Actor = "ana\nroot" }},
		{"actor", func(t *Ticket) { t.Actor = "\xff" }},
		{"actor", func(t *Ticket) { t.Actor = strings.Repeat("a", MaxActorLen+1) }},
		{"reason", func(t *Ticket) { t.Reason = "" }},
		{"reason", func(t *Ticket) { t.Reason = "why\x1b[31m" }},
		{"reason", func(t *Ticket) { t.Reason = strings.Repeat("r", MaxReasonLen+1) }},
	} {
		tk := sample()
		tc.set(&tk)
		_, err := Encode(tk)
		if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s %+v: Encode = %v, want ErrMalformed naming %s", tc.field, tk, err, tc.field)
		}
		if _, err := Sign(testKey(1), tk); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Sign = %v, want ErrMalformed", tc.field, err)
		}
	}
}

// Decode takes only what Encode makes: every cut, an extra byte, another
// version and a field that breaks its rule are refused.
func TestDecodeRefusesWhatEncodeNeverMakes(t *testing.T) {
	good, err := Encode(sample())
	if err != nil {
		t.Fatal(err)
	}
	for n := range len(good) {
		if _, err := Decode(good[:n]); !errors.Is(err, ErrMalformed) {
			t.Fatalf("cut to %d of %d bytes: %v", n, len(good), err)
		}
	}
	if _, err := Decode(append(bytes.Clone(good), 0)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a byte left over: %v", err)
	}
	other := bytes.Clone(good)
	other[0] = Version + 1
	if _, err := Decode(other); !errors.Is(err, ErrMalformed) {
		t.Fatalf("version 2: %v", err)
	}
	// The actor's first byte turned into a control character: the layout
	// still parses, the rule does not.
	bad := sample()
	bad.Actor = "Xna"
	b, _ := Encode(bad)
	b[bytes.Index(b, []byte("Xna"))] = '\n'
	if _, err := Decode(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a control character in the actor: %v", err)
	}
}

func TestCheckTime(t *testing.T) {
	for _, tc := range []struct {
		name            string
		issued, expires time.Duration // from t0
		now             time.Duration // from t0
		want            error
	}{
		{"fresh", 0, MaxLife, time.Second, nil},
		{"one second left", 0, MaxLife, MaxLife - time.Second, nil},
		{"at the expiry", 0, MaxLife, MaxLife, ErrExpired},
		{"after the expiry", 0, time.Minute, 2 * time.Minute, ErrExpired},
		{"lives one second too long", 0, MaxLife + time.Second, 0, ErrLife},
		{"lives an hour", 0, time.Hour, 0, ErrLife},
		{"expires as it is issued", 0, 0, 0, ErrLife},
		{"expires before it is issued", 0, -time.Minute, 0, ErrLife},
		{"issued a minute ahead of the cell's clock", MaxSkew, MaxSkew + time.Minute, 0, nil},
		{"issued a minute and a second ahead", MaxSkew + time.Second, MaxSkew + time.Minute, 0, ErrNotYetValid},
	} {
		tk := sample()
		tk.IssuedAt, tk.ExpiresAt = t0.Add(tc.issued), t0.Add(tc.expires)
		if err := tk.CheckTime(t0.Add(tc.now)); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("%s: CheckTime = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestSignAndParse(t *testing.T) {
	current, next, stranger := testKey(1), testKey(2), testKey(3)
	keys := keySet(t, current, next)
	tk := sample()
	for _, signer := range []ed25519.PrivateKey{current, next} {
		bearer, err := Sign(signer, tk)
		if err != nil {
			t.Fatal(err)
		}
		got, keyID, err := Parse(keys, bearer)
		wantID, _ := signing.KeyID(signer.Public())
		if err != nil || got != tk || keyID != wantID {
			t.Fatalf("Parse = %+v, %s, %v; want the ticket, signed by %s", got, keyID, err, wantID)
		}
	}
	good, _ := Sign(current, tk)
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(good, Prefix))
	flipped := bytes.Clone(raw)
	flipped[len(flipped)-1] ^= 1
	otherKey, _ := Sign(stranger, tk)
	// A good signature over bytes that are no ticket: only a bug in the
	// signer makes one, and the format check still refuses it.
	notTicket, err := signing.Sign(current, signing.KindFleetTicket, []byte("not a ticket"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		bearer string
		want   error
	}{
		{"no prefix", strings.TrimPrefix(good, Prefix), ErrMalformed},
		{"another token's prefix", "avm_" + strings.TrimPrefix(good, Prefix), ErrMalformed},
		{"only the prefix", Prefix, ErrMalformed},
		{"not base64url", Prefix + "!!!", ErrMalformed},
		{"padded base64", good + "==", ErrMalformed},
		{"standard base64 alphabet", Prefix + base64.RawStdEncoding.EncodeToString(raw), ErrMalformed},
		{"longer than any signed message", Prefix + strings.Repeat("A", base64.RawURLEncoding.EncodedLen(signing.MaxSignedSize)+4), ErrMalformed},
		{"a changed signature", Prefix + base64.RawURLEncoding.EncodeToString(flipped), signing.ErrBadSignature},
		{"a key the cell does not hold", otherKey, signing.ErrUnknownKey},
		{"a signed payload that is no ticket", Prefix + base64.RawURLEncoding.EncodeToString(notTicket), ErrMalformed},
	} {
		if _, _, err := Parse(keys, tc.bearer); !errors.Is(err, tc.want) {
			t.Errorf("%s: Parse = %v, want %v", tc.name, err, tc.want)
		}
	}
	// The zero key set (no key configured) takes nothing.
	if _, _, err := Parse(signing.KeySet{}, good); !errors.Is(err, signing.ErrUnknownKey) {
		t.Fatalf("no keys: %v", err)
	}
}

// The kind is signed: no other object the region's key signs passes as a
// ticket, even with a ticket's exact payload, and a ticket passes as no
// other kind.
func TestTicketKindIsDomainSeparated(t *testing.T) {
	priv := testKey(1)
	keys := keySet(t, priv)
	payload, err := Encode(sample())
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"placement-record", "fleet-ticket-v2", "fleet", "test-kind"} {
		other, err := signing.Sign(priv, kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := Parse(keys, Prefix+base64.RawURLEncoding.EncodeToString(other)); !errors.Is(err, signing.ErrWrongKind) {
			t.Errorf("a %q object as a ticket: %v, want ErrWrongKind", kind, err)
		}
	}
	bearer, _ := Sign(priv, sample())
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(bearer, Prefix))
	if _, _, err := signing.Verify(keys, "placement-record", raw); !errors.Is(err, signing.ErrWrongKind) {
		t.Fatalf("a ticket as a placement record: %v, want ErrWrongKind", err)
	}
}

func TestSignRequest(t *testing.T) {
	priv := testKey(1)
	keys := keySet(t, priv)
	in := Issue{Cell: "use1-acme-7", Action: "rollout.start", Actor: "ana@aerol.ai", Reason: "v0.7.14", Now: t0.Add(500 * time.Millisecond), Life: 2 * time.Minute}
	for _, tc := range []struct {
		name, method, target string
		body                 io.Reader
		wantPath             string
		wantBody             string
	}{
		{"a body", http.MethodPost, "/v1/cluster/upgrade", strings.NewReader(`{"version":"v0.7.14"}`), "/v1/cluster/upgrade", `{"version":"v0.7.14"}`},
		{"a query", http.MethodPost, "/v1/cluster/upgrade?driver=operator", nil, "/v1/cluster/upgrade?driver=operator", ""},
		{"an escaped path", http.MethodPost, "/v1/cluster/nodes/w%2F1/drain", nil, "/v1/cluster/nodes/w%2F1/drain", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, tc.body)
			got, err := SignRequest(priv, req, in)
			if err != nil {
				t.Fatal(err)
			}
			// The body is put back for the request to send.
			if b, _ := io.ReadAll(req.Body); string(b) != tc.wantBody {
				t.Fatalf("body after signing = %q, want %q", b, tc.wantBody)
			}
			bearer, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
			if !ok {
				t.Fatalf("Authorization = %q", req.Header.Get("Authorization"))
			}
			parsed, _, err := Parse(keys, bearer)
			if err != nil || parsed != got {
				t.Fatalf("Parse = %+v, %v; want %+v", parsed, err, got)
			}
			if got.Method != tc.method || got.Path != tc.wantPath || got.BodySHA256 != sha256.Sum256([]byte(tc.wantBody)) ||
				got.Path != RequestPath(req.URL) || !got.IssuedAt.Equal(t0) || got.ExpiresAt.Sub(got.IssuedAt) != in.Life {
				t.Fatalf("ticket = %+v", got)
			}
			if got.CheckTime(t0.Add(time.Minute)) != nil {
				t.Fatal("a fresh ticket fails its time check")
			}
		})
	}
	// Two tickets for one request differ in their id: each is its own call.
	a, _ := SignRequest(priv, httptest.NewRequest(http.MethodPost, "/v1/cluster/upgrade/stop", nil), in)
	b, _ := SignRequest(priv, httptest.NewRequest(http.MethodPost, "/v1/cluster/upgrade/stop", nil), in)
	if a.ID == b.ID || a.IDString() == b.IDString() || len(a.IDString()) != 2*IDSize {
		t.Fatalf("ids %s and %s", a.IDString(), b.IDString())
	}
	// A bad field fails before anything is signed or set.
	req := httptest.NewRequest(http.MethodPost, "/v1/cluster/upgrade", nil)
	bad := in
	bad.Cell = "Not A Cell"
	if _, err := SignRequest(priv, req, bad); !errors.Is(err, ErrMalformed) || req.Header.Get("Authorization") != "" {
		t.Fatalf("a bad cell: %v, header %q", err, req.Header.Get("Authorization"))
	}
	// A body that cannot be read is an error, not a ticket for no body.
	req = httptest.NewRequest(http.MethodPost, "/v1/cluster/upgrade", nil)
	req.Body = io.NopCloser(failingReader{})
	if _, err := SignRequest(priv, req, in); err == nil || req.Header.Get("Authorization") != "" {
		t.Fatalf("an unreadable body: %v", err)
	}
	// A seed is not a signing key.
	if _, err := SignRequest(ed25519.PrivateKey(priv.Seed()), httptest.NewRequest(http.MethodPost, "/v1/cluster/upgrade", nil), in); !errors.Is(err, signing.ErrUnsupportedKey) {
		t.Fatalf("a seed as the key: %v", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("disk gone") }

func TestRequestPath(t *testing.T) {
	for raw, want := range map[string]string{
		"https://cell.example/v1/cluster/upgrade":                  "/v1/cluster/upgrade",
		"https://cell.example/v1/cluster/upgrade?driver=operator":  "/v1/cluster/upgrade?driver=operator",
		"https://cell.example/v1/cluster/nodes/a%20b/drain?x=1&y=": "/v1/cluster/nodes/a%20b/drain?x=1&y=",
		"https://cell.example":                                     "/",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := RequestPath(u); got != want {
			t.Errorf("RequestPath(%s) = %q, want %q", raw, got, want)
		}
	}
}

func TestValidNames(t *testing.T) {
	for s, want := range map[string]bool{"use1-acme-7": true, "7": true, "": false, "Use1": false, "a_b": false, strings.Repeat("a", 64): false} {
		if ValidCell(s) != want {
			t.Errorf("ValidCell(%q) != %v", s, want)
		}
	}
	for s, want := range map[string]bool{"node.drain": true, "rollout.start": true, "a": true, "": false, "Node.drain": false, ".drain": false, "9node": false, "node_drain": false} {
		if ValidAction(s) != want {
			t.Errorf("ValidAction(%q) != %v", s, want)
		}
	}
}
