package config

import (
	"strings"
	"testing"
	"time"
)

// TestFirecrackerHandshakeTimeout: SB_FIRECRACKER_HANDSHAKE_TIMEOUT keeps
// the old fixed 5 s when unset, takes any duration from the floor (1s) to
// the cap (2m), and stops the boot on anything else, naming the setting: a
// typo that fell back to 5 s would leave a slow host failing every boot
// (issue #1499), and one that went through as 5ms would fail sound boots.
func TestFirecrackerHandshakeTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        time.Duration
		wantErr     bool
	}{
		{name: "default", want: 5 * time.Second},
		{name: "longer, for nested KVM", value: " 30s ", want: 30 * time.Second},
		{name: "shorter", value: "1500ms", want: 1500 * time.Millisecond},
		{name: "the floor", value: "1s", want: MinFirecrackerHandshakeTimeout},
		{name: "under the floor", value: "999ms", wantErr: true},
		{name: "milliseconds for seconds", value: "5ms", wantErr: true},
		{name: "the cap", value: "2m", want: MaxFirecrackerHandshakeTimeout},
		{name: "over the cap", value: "2m1s", wantErr: true},
		{name: "minutes for seconds", value: "30m", wantErr: true},
		{name: "zero", value: "0s", wantErr: true},
		{name: "negative", value: "-5s", wantErr: true},
		{name: "a bare number", value: "30", wantErr: true},
		{name: "garbage", value: "thirty seconds", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "pat-token")
			t.Setenv("SB_ENTERPRISE_MODE", "false")
			t.Setenv("SB_FIRECRACKER_HANDSHAKE_TIMEOUT", tc.value)
			cfg, err := Load()
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "SB_FIRECRACKER_HANDSHAKE_TIMEOUT must be a duration from 1s to 2m0s") {
					t.Fatalf("Load = %v, want an SB_FIRECRACKER_HANDSHAKE_TIMEOUT error that names the range", err)
				}
				return
			}
			if err != nil || cfg.FirecrackerHandshakeTimeout != tc.want {
				t.Fatalf("FirecrackerHandshakeTimeout = %v, %v; want %v", cfg.FirecrackerHandshakeTimeout, err, tc.want)
			}
		})
	}
	if DefaultFirecrackerHandshakeTimeout != 5*time.Second {
		t.Fatalf("DefaultFirecrackerHandshakeTimeout = %v, want the 5s the handshake always had", DefaultFirecrackerHandshakeTimeout)
	}
}
