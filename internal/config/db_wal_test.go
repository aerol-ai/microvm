package config

import (
	"strings"
	"testing"
)

// SB_DB_WAL_SIZE_LIMIT is unset unless set (the store then opens as it
// always has), 0 is a value of its own, and a value that does not parse or
// is below 0 refuses the boot instead of leaving the store as it was.
func TestDBWALSizeLimitConfig(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "tok")
	t.Setenv("SB_PUBLIC_HOST", "127.0.0.1")
	t.Setenv("SB_DB_PATH", t.TempDir()+"/db.sqlite")
	t.Setenv("SB_CONTAINER_RUNTIME", "docker")
	t.Setenv("SB_TOOLBOX_BINARY_PATH", t.TempDir()+"/toolboxd")

	const refused = "SB_DB_WAL_SIZE_LIMIT must be a whole number of bytes, 0 or more"
	for _, tc := range []struct {
		name, env string
		want      int64 // -1: unset (nil)
		err       string
	}{
		{name: "unset", want: -1},
		{name: "blank", env: "  ", want: -1},
		{name: "0 cuts it back after every checkpoint", env: "0", want: 0},
		{name: "a size", env: " 4194304 ", want: 4 << 20},
		{name: "negative", env: "-1", err: refused + ` (0 cuts the WAL back after every checkpoint), got "-1"`},
		{name: "a unit", env: "4MB", err: refused},
		{name: "a fraction", env: "1.5", err: refused},
		// Base 10 only: Go's other forms are not what the chart writes.
		{name: "hex", env: "0x10", err: refused},
		{name: "underscores", env: "1_000", err: refused},
		{name: "past int64", env: "9223372036854775808", err: refused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_DB_WAL_SIZE_LIMIT", tc.env)
			cfg, err := Load()
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("Load() error = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load(): %v", err)
			}
			switch {
			case tc.want == -1 && cfg.DBWALSizeLimit != nil:
				t.Fatalf("DBWALSizeLimit = %d, want unset", *cfg.DBWALSizeLimit)
			case tc.want >= 0 && (cfg.DBWALSizeLimit == nil || *cfg.DBWALSizeLimit != tc.want):
				t.Fatalf("DBWALSizeLimit = %v, want %d", cfg.DBWALSizeLimit, tc.want)
			}
		})
	}
}
