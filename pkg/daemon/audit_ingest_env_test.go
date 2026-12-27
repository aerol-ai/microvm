package daemon

import (
	"os"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// #2059 P3-3: config keeps the ingest keys and the environment loses them,
// so no process sandboxd starts inherits them.
func TestDropAuditIngestKeysFromEnvKeepsThemInConfigOnly(t *testing.T) {
	t.Setenv("SB_AUDIT_INGEST_TOKEN", "current-ingest-key")
	t.Setenv("SB_AUDIT_INGEST_TOKEN_PREVIOUS", "previous-ingest-key")
	t.Setenv("SB_PAT_TOKEN", "test-pat-token-0123456789abcdef0123")
	t.Setenv("SB_AUDIT_INGEST_PORT", "7799")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	dropAuditIngestKeysFromEnv()
	if cfg.AuditIngestToken != "current-ingest-key" || cfg.AuditIngestTokenPrevious != "previous-ingest-key" {
		t.Fatalf("config lost the keys: %q %q", cfg.AuditIngestToken, cfg.AuditIngestTokenPrevious)
	}
	// The names are spelled out, not read from auditIngestKeyEnv: a list
	// that loses one must fail here.
	for _, k := range []string{"SB_AUDIT_INGEST_TOKEN", "SB_AUDIT_INGEST_TOKEN_PREVIOUS"} {
		if v, ok := os.LookupEnv(k); ok {
			t.Fatalf("%s still in the environment: %q", k, v)
		}
	}
	// Not a key: workers read the port from the environment.
	if os.Getenv("SB_AUDIT_INGEST_PORT") != "7799" {
		t.Fatal("SB_AUDIT_INGEST_PORT was taken out too")
	}
}

// Run drops the keys right after config.Load, before anything it starts
// could copy the environment.
func TestRunDropsAuditIngestKeysRightAfterConfigLoad(t *testing.T) {
	src, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	load, drop, logLevel := strings.Index(text, "config.Load()"), strings.Index(text, "dropAuditIngestKeysFromEnv()"), strings.Index(text, "applyLogLevel(cfg.LogLevel")
	if load < 0 || drop < 0 || logLevel < 0 || drop < load || drop > logLevel {
		t.Fatalf("config.Load at %d, dropAuditIngestKeysFromEnv at %d, applyLogLevel at %d: the keys must leave the environment right after the load", load, drop, logLevel)
	}
}
