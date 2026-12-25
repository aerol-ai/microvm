package edgedns

import (
	"strings"
	"testing"
)

// NewDNSState turns any condition into a DNS part that Check takes.
func TestNewDNSState(t *testing.T) {
	long := strings.Repeat("é", maxReportMessage) // 2 bytes each: the cut lands mid-rune
	for _, tc := range []struct {
		name                    string
		status, reason, message string
		want                    DNSState
	}{
		{"as it is", "True", "Pointed", "acme.aerol.cloud points at the edge", DNSState{Status: DNSStatusTrue, Reason: "Pointed", Message: "acme.aerol.cloud points at the edge"}},
		{"False", "False", "WrongAddress", "x", DNSState{Status: DNSStatusFalse, Reason: "WrongAddress", Message: "x"}},
		{"an unknown status", "Maybe", "", "", DNSState{Status: DNSStatusUnknown}},
		{"no status", "", "", "", DNSState{Status: DNSStatusUnknown}},
		{"a reason with other runes", "Unknown", "Lookup_Failed: timeout,2", "", DNSState{Status: DNSStatusUnknown, Reason: "LookupFailedtimeout2"}},
		{"a long reason", "Unknown", strings.Repeat("ab", 40), "", DNSState{Status: DNSStatusUnknown, Reason: strings.Repeat("ab", 32)}},
		{"control characters", "False", "R", "line one\nline two\tend\x00", DNSState{Status: DNSStatusFalse, Reason: "R", Message: "line one line two end "}},
		{"bad UTF-8", "False", "R", "a\xffb", DNSState{Status: DNSStatusFalse, Reason: "R", Message: "ab"}},
		{"format characters", "False", "R", "ok \u202eeurt\u200b", DNSState{Status: DNSStatusFalse, Reason: "R", Message: "ok  eurt "}},
		{"a long message", "False", "R", "x" + long, DNSState{Status: DNSStatusFalse, Reason: "R", Message: "x" + strings.Repeat("é", (maxReportMessage-1)/2)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := NewDNSState(tc.status, tc.reason, tc.message)
			if got != tc.want {
				t.Fatalf("NewDNSState = %+v, want %+v", got, tc.want)
			}
			if _, err := (Report{Domain: "acme.aerol.cloud", DNS: got}).Check(Rules{Domain: "acme.aerol.cloud"}); err != nil {
				t.Fatalf("Check refused what NewDNSState made: %v", err)
			}
		})
	}
}
