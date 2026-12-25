package linkwire

import (
	"encoding/json"
	"testing"
	"time"
)

// The field names are the contract Aerol's enrollment service reads.
func TestStatusWire(t *testing.T) {
	since := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		st   Status
		want string
	}{
		{Status{}, `{"linked_gateways":0}`},
		{Status{LinkedGateways: 3, LinkedSince: &since}, `{"linked_gateways":3,"linked_since":"2027-01-15T08:00:00Z"}`},
	} {
		b, err := json.Marshal(tc.st)
		if err != nil || string(b) != tc.want {
			t.Fatalf("Marshal = %s (%v), want %s", b, err, tc.want)
		}
		var back Status
		if err := json.Unmarshal(b, &back); err != nil || back.LinkedGateways != tc.st.LinkedGateways ||
			(back.LinkedSince == nil) != (tc.st.LinkedSince == nil) || (back.LinkedSince != nil && !back.LinkedSince.Equal(*tc.st.LinkedSince)) {
			t.Fatalf("round trip of %s = %+v (%v)", b, back, err)
		}
	}
	if StatusPath != "/v1/cluster/link-status" || ErrCodeNoLink != "no_link" || ErrCodeNotLeader != "not_leader" {
		t.Fatal("the path or an error code changed: the enrollment service matches on them")
	}
}
