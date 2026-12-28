package config

import "testing"

// SB_EXPOSE_TCP=false refuses protocol=tcp exposes (an install whose ingress
// publishes no host-port range, such as the Helm chart). Unset or true keeps
// them, as before.
func TestExposeTCPConfig(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "tok")
	t.Setenv("SB_PUBLIC_HOST", "127.0.0.1")
	t.Setenv("SB_DB_PATH", t.TempDir()+"/db.sqlite")
	t.Setenv("SB_CONTAINER_RUNTIME", "docker")
	t.Setenv("SB_TOOLBOX_BINARY_PATH", t.TempDir()+"/toolboxd")
	for value, off := range map[string]bool{"": false, "true": false, "false": true} {
		t.Setenv("SB_EXPOSE_TCP", value)
		cfg, err := Load()
		if err != nil || cfg.TCPExposeOff != off {
			t.Fatalf("%q: off=%v %v, want %v", value, cfg.TCPExposeOff, err, off)
		}
	}
}

// SB_TCP_PUBLIC_URL=false leaves a raw-TCP exposure's public address out of
// the answer (the Helm chart with edge.exposeTCP, #2072). Unset or true
// keeps it, as before.
func TestTCPPublicURLConfig(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "tok")
	t.Setenv("SB_PUBLIC_HOST", "127.0.0.1")
	t.Setenv("SB_DB_PATH", t.TempDir()+"/db.sqlite")
	t.Setenv("SB_CONTAINER_RUNTIME", "docker")
	t.Setenv("SB_TOOLBOX_BINARY_PATH", t.TempDir()+"/toolboxd")
	for value, off := range map[string]bool{"": false, "true": false, "false": true} {
		t.Setenv("SB_TCP_PUBLIC_URL", value)
		cfg, err := Load()
		if err != nil || cfg.TCPPublicURLOff != off {
			t.Fatalf("%q: off=%v %v, want %v", value, cfg.TCPPublicURLOff, err, off)
		}
	}
}
