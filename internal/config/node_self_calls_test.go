package config

import (
	"strings"
	"testing"
)

// SB_NODE_SELF_CALLS (#2015): enforce by default and when blank, observe
// when asked, in any case and with spaces, and a boot error for any other
// word, naming the setting.
func TestNodeSelfCallsConfig(t *testing.T) {
	for _, tc := range []struct {
		env, want, wantErr string
	}{
		{"", NodeSelfCallsEnforce, ""},
		{"   ", NodeSelfCallsEnforce, ""},
		{"enforce", NodeSelfCallsEnforce, ""},
		{"observe", NodeSelfCallsObserve, ""},
		{" Observe ", NodeSelfCallsObserve, ""},
		{"off", "", `SB_NODE_SELF_CALLS must be "enforce" or "observe", got "off"`},
		{"true", "", "SB_NODE_SELF_CALLS must be"},
	} {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv("SB_ENTERPRISE_MODE", "false")
			t.Setenv("SB_PAT_TOKEN", "pat-token")
			t.Setenv("SB_NODE_SELF_CALLS", tc.env)
			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Load error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.NodeSelfCalls != tc.want {
				t.Fatalf("NodeSelfCalls = %q, want %q", cfg.NodeSelfCalls, tc.want)
			}
		})
	}
}
