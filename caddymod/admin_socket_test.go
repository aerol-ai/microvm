package caddymod

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

// install.sh's Caddyfile puts the admin API on a unix socket with
// `admin unix/<path>|0220` (scripts/install.sh, CADDY_ADMIN_LISTEN). This
// Caddy reads that line as that listen address, file mode included.
func TestCaddyfileAdminOnASocket(t *testing.T) {
	const listen = "unix//run/aerolvm-caddy/admin.sock|0220"
	src := "{\n\tadmin " + listen + "\n}\n\n:80 {\n\trespond \"Sandbox not found\" 404\n}\n"
	out, warnings, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(src), nil)
	if err != nil {
		t.Fatalf("adapt: %v (%v)", err, warnings)
	}
	var cfg struct {
		Admin struct {
			Listen string `json:"listen"`
		} `json:"admin"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Admin.Listen != listen {
		t.Fatalf("admin listen = %q, want %q", cfg.Admin.Listen, listen)
	}
}

// A node install.sh moves off the TCP admin port gets `caddy reload
// --address localhost:2019`: a POST /load through the old port of a config
// whose admin is the socket. Caddy then answers on the socket, with the
// socket's mode, and no longer on the port.
func TestAdminMovesFromTCPToASocketOnLoad(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	// A socket path must fit in sun_path (104 bytes on macOS).
	dir, err := os.MkdirTemp("", "cadm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "admin.sock")
	tcp := freeAddr(t)

	admin := func(listen string) []byte {
		b, _ := json.Marshal(map[string]any{"admin": map[string]any{"listen": listen, "config": map[string]any{"persist": false}}})
		return b
	}
	if err := caddy.Load(admin(tcp), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	plain := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
	req, _ := http.NewRequest(http.MethodPost, "http://"+tcp+"/load", bytes.NewReader(admin("unix/"+sock+"|0220")))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "must-revalidate") // caddy reload --force
	resp, err := plain.Do(req)
	if err != nil {
		t.Fatalf("load through the TCP port: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("load through the TCP port: %d %s", resp.StatusCode, body)
	}

	info, err := os.Stat(sock)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("no admin socket after the load: %v %v", info, err)
	}
	if perm := info.Mode().Perm(); perm != 0o220 {
		t.Fatalf("admin socket mode %o, want 220", perm)
	}

	onSocket := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
	resp, err = onSocket.Get("http://localhost/config/admin/listen")
	if err != nil {
		t.Fatalf("admin on the socket: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), sock) {
		t.Fatalf("admin on the socket: %d %s", resp.StatusCode, body)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := plain.Get("http://" + tcp + "/config/")
		if err != nil {
			break // the TCP port is closed
		}
		_ = resp.Body.Close()
		if time.Now().After(deadline) {
			t.Fatalf("the TCP admin port still answers (%d) after the move", resp.StatusCode)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
