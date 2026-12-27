package auditlog

import (
	"errors"
	"testing"
	"time"
)

// The ingest tells a capability signed by another key (it tries the
// previous key on it, #2059) from one whose time is up: each failure is its
// own error value.
func TestParseAndVerifyEgressCapabilityErrorValues(t *testing.T) {
	now := time.Now().UTC()
	live, err := MintEgressCapability("key", "sb-1", "inc-1", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseAndVerifyEgressCapability("other-key", live, now); !errors.Is(err, ErrCapabilityMismatch) {
		t.Fatalf("another key's capability: err = %v, want ErrCapabilityMismatch", err)
	}
	expired, err := MintEgressCapability("key", "sb-1", "inc-1", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseAndVerifyEgressCapability("key", expired, now); !errors.Is(err, ErrCapabilityExpired) {
		t.Fatalf("expired capability: err = %v, want ErrCapabilityExpired", err)
	}
	// An expired capability of another key is a mismatch: the mac is checked
	// first, so nothing says whether a stranger's capability is still live.
	if _, _, err := ParseAndVerifyEgressCapability("other-key", expired, now); !errors.Is(err, ErrCapabilityMismatch) {
		t.Fatalf("another key's expired capability: err = %v, want ErrCapabilityMismatch", err)
	}
	if _, _, err := ParseAndVerifyEgressCapability("key", "a|b|c", now); errors.Is(err, ErrCapabilityMismatch) || errors.Is(err, ErrCapabilityExpired) || err == nil {
		t.Fatalf("malformed capability: err = %v, want a malformed error", err)
	}
}

func TestCapabilityFields(t *testing.T) {
	exp := time.Unix(1_900_000_000, 0).UTC()
	capability, err := MintEgressCapability("key", "sb-1", "inc-1", exp)
	if err != nil {
		t.Fatal(err)
	}
	sb, inc, gotExp, ok := CapabilityFields(" " + capability + " ")
	if !ok || sb != "sb-1" || inc != "inc-1" || !gotExp.Equal(exp) {
		t.Fatalf("CapabilityFields = %q %q %v %v, want sb-1 inc-1 %v true", sb, inc, gotExp, ok, exp)
	}
	for _, bad := range []string{"", "a|b|c", "sb|inc|soon|mac", "|inc|1|mac", "sb||1|mac", "sb|inc|1|"} {
		if _, _, _, ok := CapabilityFields(bad); ok {
			t.Errorf("CapabilityFields(%q) ok, want refused", bad)
		}
	}
}
