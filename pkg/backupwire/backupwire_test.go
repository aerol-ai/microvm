package backupwire

import (
	"strings"
	"testing"
)

func TestPath(t *testing.T) {
	for id, want := range map[string]string{
		"server-0": "/v1/cluster/nodes/server-0/backup",
		"a/b c":    "/v1/cluster/nodes/a%2Fb%20c/backup",
	} {
		if got := Path(id); got != want {
			t.Errorf("Path(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestValidSHA256(t *testing.T) {
	good := strings.Repeat("0123456789abcdef", 4)
	for s, want := range map[string]bool{
		good:                    true,
		strings.ToUpper(good):   false, // the server sends lower case
		good[:63]:               false,
		good + "0":              false,
		good[:63] + "g":         false,
		"":                      false,
		strings.Repeat("é", 32): false,
	} {
		if got := ValidSHA256(s); got != want {
			t.Errorf("ValidSHA256(%q) = %v, want %v", s, got, want)
		}
	}
}
