package config

import (
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// #2336: the total cap on the WASM workers' audit spill folders. 1 GiB by
// default; a value below one worker's own cap, or one that does not parse,
// refuses the boot.
func TestAuditWasmSpillMaxBytes(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "tok")
	t.Setenv("SB_PUBLIC_HOST", "127.0.0.1")
	t.Setenv("SB_DB_PATH", t.TempDir()+"/db.sqlite")
	t.Setenv("SB_CONTAINER_RUNTIME", "docker")
	t.Setenv("SB_TOOLBOX_BINARY_PATH", t.TempDir()+"/toolboxd")

	if DefaultAuditWasmSpillMaxBytes != 256*auditlog.WorkerSpillMaxBytes {
		t.Fatalf("the default is %d, not 256 workers at their own cap", DefaultAuditWasmSpillMaxBytes)
	}
	for _, tc := range []struct {
		name string
		env  string
		want int64
		err  string
	}{
		{name: "1 GiB by default", want: 1 << 30},
		{name: "set", env: "536870912", want: 512 << 20},
		{name: "one worker's cap", env: "4194304", want: auditlog.WorkerSpillMaxBytes},
		{name: "below one worker's cap", env: "4194303", err: "SB_AUDIT_WASM_SPILL_MAX_BYTES must be at least 4194304"},
		{name: "zero", env: "0", err: "SB_AUDIT_WASM_SPILL_MAX_BYTES must be at least 4194304"},
		{name: "negative", env: "-1", err: "SB_AUDIT_WASM_SPILL_MAX_BYTES must be at least 4194304"},
		{name: "does not parse", env: "512MB", err: `SB_AUDIT_WASM_SPILL_MAX_BYTES must be a whole number of bytes, got "512MB"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_AUDIT_WASM_SPILL_MAX_BYTES", tc.env)
			cfg, err := Load()
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("Load() error = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.AuditWasmSpillMaxBytes != tc.want {
				t.Fatalf("AuditWasmSpillMaxBytes = %d, want %d", cfg.AuditWasmSpillMaxBytes, tc.want)
			}
		})
	}
}
