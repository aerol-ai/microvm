package config

import "testing"

// A move of a sandbox that is not confidential carries its audit records
// only when asked (SB_MOVE_CARRIES_AUDIT_RECORDS); a confidential one
// always does, whatever this says.
func TestMoveCarriesAuditRecordsSetting(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want bool
	}{
		{"", false},
		{"false", false},
		{"true", true},
		{"1", true},
	} {
		t.Setenv("SB_PAT_TOKEN", "pat-token")
		t.Setenv("SB_ENTERPRISE_MODE", "false")
		t.Setenv("SB_MOVE_CARRIES_AUDIT_RECORDS", tc.env)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MoveCarriesAuditRecords != tc.want {
			t.Fatalf("SB_MOVE_CARRIES_AUDIT_RECORDS=%q: %v, want %v", tc.env, cfg.MoveCarriesAuditRecords, tc.want)
		}
	}
}
