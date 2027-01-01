package joinproxy

import (
	"net/netip"
	"strings"
	"testing"
)

func prefixes(t *testing.T, raw string) []netip.Prefix {
	t.Helper()
	p, err := ParseTrusted(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The token is pinned: sandboxd writes it and the operator compares it, so
// a change in its form would read every server as running other settings.
// The digests were worked out apart from this code (sha256 of the sorted
// ranges, one per line).
func TestToken(t *testing.T) {
	for _, tc := range []struct {
		name, trusted string
		optional      bool
		want          string
	}{
		{"none", "", false, ""},
		{"none, optional", "", true, ""},
		{"two ranges, required", "10.40.102.0/28,10.40.102.16/28", false, "r:ef0c6a94f7e3c89b"},
		{"the same, optional", "10.40.102.0/28,10.40.102.16/28", true, "o:ef0c6a94f7e3c89b"},
		{"another order, spaces", "10.40.102.16/28 10.40.102.0/28", false, "r:ef0c6a94f7e3c89b"},
		{"unmasked and repeated", "10.40.102.5/28,10.40.102.16/28,10.40.102.0/28", false, "r:ef0c6a94f7e3c89b"},
		{"an address and IPv6", "2001:db8::/48,10.40.102.4", false, "r:b6ffefc46d125ebf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Token(prefixes(t, tc.trusted), tc.optional); got != tc.want {
				t.Fatalf("Token = %q, want %q", got, tc.want)
			}
		})
	}
	if Token(prefixes(t, "10.40.102.0/28"), false) == Token(prefixes(t, "10.40.102.0/29"), false) {
		t.Fatal("two trust sets share a token")
	}
}

// A server's environment reads as the server reads it: the mode defaults
// to required, and settings a server would refuse give no token (it
// would not start, so it runs no listener).
func TestEnvToken(t *testing.T) {
	for _, tc := range []struct{ trusted, header, want string }{
		{"10.40.102.0/28,10.40.102.16/28", "", "r:ef0c6a94f7e3c89b"},
		{"10.40.102.0/28,10.40.102.16/28", "required", "r:ef0c6a94f7e3c89b"},
		{"10.40.102.0/28,10.40.102.16/28", " Optional ", "o:ef0c6a94f7e3c89b"},
		{"", "optional", ""},
		{"0.0.0.0/0", "", ""},
		{"10.40.102.0/28", "sometimes", ""},
	} {
		if got := EnvToken(tc.trusted, tc.header); got != tc.want {
			t.Errorf("EnvToken(%q, %q) = %q, want %q", tc.trusted, tc.header, got, tc.want)
		}
	}
	if !TokenOptional("o:ef0c6a94f7e3c89b") || TokenOptional("r:ef0c6a94f7e3c89b") || TokenOptional("") {
		t.Fatal("TokenOptional")
	}
}

func TestParse(t *testing.T) {
	for _, tc := range []struct{ raw, err string }{
		{"10.40.102.0/28, 10.40.102.4\t2001:db8::/48\n", ""},
		{"10.40.0.0/16,2001:db8::/48", ""},
		{"0.0.0.0/0", "trusts every address"},
		{"::/0", "trusts every address"},
		{"10.40.0.0/15", "wider than /16"},
		{"2001:db8::/47", "wider than /48"},
		{"::ffff:a28:6600/120", "IPv4-mapped"},
		{"routers", "not an address or a CIDR range"},
		{"fe80::1%eth0", "not an address or a CIDR range"},
	} {
		_, err := ParseTrusted(tc.raw)
		if (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("ParseTrusted(%q) = %v, want %q", tc.raw, err, tc.err)
		}
	}
	for raw, want := range map[string]string{"": HeaderRequired, "required": HeaderRequired, "OPTIONAL": HeaderOptional} {
		if got, err := ParseHeader(raw); err != nil || got != want {
			t.Errorf("ParseHeader(%q) = %q, %v", raw, got, err)
		}
	}
	if _, err := ParseHeader("sometimes"); err == nil {
		t.Error("ParseHeader took sometimes")
	}
}

// Covers: a wider or equal range covers; a narrower one, another family
// or a missing range does not; nothing is covered by anything.
func TestCovers(t *testing.T) {
	for _, tc := range []struct {
		have, want string
		ok         bool
	}{
		{"10.40.102.0/24", "10.40.102.0/28,10.40.102.16/28", true},
		{"10.40.102.0/28,10.40.102.16/28", "10.40.102.16/28,10.40.102.0/28", true},
		{"10.40.102.0/28", "10.40.102.0/28,10.40.102.16/28", false},
		{"10.40.102.0/28", "10.40.102.0/24", false},
		{"10.40.102.0/28", "10.40.102.4", true},
		{"2001:db8::/48", "10.40.102.4", false},
		{"", "10.40.102.4", false},
		{"10.40.102.0/28", "", true},
	} {
		if got := Covers(prefixes(t, tc.have), prefixes(t, tc.want)); got != tc.ok {
			t.Errorf("Covers(%q, %q) = %v, want %v", tc.have, tc.want, got, tc.ok)
		}
	}
}
