package identitywire

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// TestRenewalTokenID: the successor's id is a token id, the same on every
// call, and another token's successor has another id. A malformed id has
// none.
func TestRenewalTokenID(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		old := mustToken(t).ID
		id, ok := RenewalTokenID(old)
		again, ok2 := RenewalTokenID(old)
		if !ok || !ok2 || id != again || !ValidAPITokenID(id) || id == old {
			t.Fatalf("RenewalTokenID(%s) = %q %v, then %q %v", old, id, ok, again, ok2)
		}
		if seen[id] {
			t.Fatalf("two tokens share the successor id %s", id)
		}
		seen[id] = true
	}
	for _, bad := range []string{"", "tok_", "tok_short", "avm_abcdefghijkl", "tok_abcdefghijk!"} {
		if id, ok := RenewalTokenID(bad); ok || id != "" {
			t.Errorf("RenewalTokenID(%q) = %q, %v; want none", bad, id, ok)
		}
	}
	// A successor's successor is a new id again: a chain never loops back.
	first, _ := RenewalTokenID("tok_abcdefghijkl")
	second, _ := RenewalTokenID(first)
	if second == first || second == "tok_abcdefghijkl" {
		t.Fatalf("chain %s -> %s -> %s loops", "tok_abcdefghijkl", first, second)
	}
}

// TestRenewalTokenName: the stem is kept, an earlier renewal's part is
// replaced rather than stacked, and a long stem is cut to 64 characters.
func TestRenewalTokenName(t *testing.T) {
	const newID = "tok_NEWID0000001"
	long := strings.Repeat("a", 64)
	cases := []struct{ old, want string }{
		{"cell-a-enrollment", "cell-a-enrollment.r-NEWID0000001"},
		{"cell-a-enrollment.r-OLDID0000001", "cell-a-enrollment.r-NEWID0000001"},
		// Not a renewal part: the id after it is not a token id.
		{"cell-a.r-short", "cell-a.r-short.r-NEWID0000001"},
		// Nothing before the part: kept as the stem.
		{".r-OLDID0000001", ".r-OLDID0000001.r-NEWID0000001"},
		{long, long[:49] + ".r-NEWID0000001"},
	}
	for _, tc := range cases {
		got := RenewalTokenName(tc.old, newID)
		if got != tc.want || !ValidTokenName(got) {
			t.Errorf("RenewalTokenName(%q) = %q (valid %v), want %q", tc.old, got, ValidTokenName(got), tc.want)
		}
	}
}

// TestRenewalMessage: each field changes the message, and no two splits
// of the same bytes give the same message.
func TestRenewalMessage(t *testing.T) {
	at := time.Unix(1700000000, 5)
	base := RenewalMessage("secret", "tok_abcdefghijkl", at)
	if !bytes.Equal(base, RenewalMessage("secret", "tok_abcdefghijkl", at)) {
		t.Fatal("the same inputs must give the same message")
	}
	for name, other := range map[string][]byte{
		"secret": RenewalMessage("secreT", "tok_abcdefghijkl", at),
		"id":     RenewalMessage("secret", "tok_abcdefghijkm", at),
		"time":   RenewalMessage("secret", "tok_abcdefghijkl", at.Add(time.Nanosecond)),
		"split":  RenewalMessage("secrettok_", "abcdefghijkl", at),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("changing the %s gives the same message", name)
		}
	}
}

// TestRenewedAPIToken: a 32-byte MAC makes a token that parses back as
// itself; anything else is refused.
func TestRenewedAPIToken(t *testing.T) {
	mac := bytes.Repeat([]byte{0xA5}, 32)
	tok, err := RenewedAPIToken("tok_abcdefghijkl", mac)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseAPIToken(tok.Plaintext())
	if err != nil || got != tok {
		t.Fatalf("parse = %+v, %v; want %+v", got, err, tok)
	}
	for name, call := range map[string]func() (APIToken, error){
		"short mac": func() (APIToken, error) { return RenewedAPIToken("tok_abcdefghijkl", mac[:31]) },
		"bad id":    func() (APIToken, error) { return RenewedAPIToken("tok_bad", mac) },
	} {
		if _, err := call(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// TestHashStreamReadsAcrossBlocks: a read longer than one block, and a
// read split over several calls, give the same bytes.
func TestHashStreamReadsAcrossBlocks(t *testing.T) {
	whole := make([]byte, 100)
	if n, err := (&hashStream{seed: "s"}).Read(whole); n != 100 || err != nil {
		t.Fatalf("read = %d, %v", n, err)
	}
	h := &hashStream{seed: "s"}
	var parts []byte
	for _, size := range []int{1, 31, 33, 35} {
		buf := make([]byte, size)
		if _, err := h.Read(buf); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, buf...)
	}
	if !bytes.Equal(whole, parts) {
		t.Fatal("split reads differ from one read")
	}
}
