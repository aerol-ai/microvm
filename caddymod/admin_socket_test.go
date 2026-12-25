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

// adminTestConfig is a node's running config: the admin API on listen, and
// one server whose only route is one sandboxd wrote through the admin API
// (@id "sb"), not one from the Caddyfile.
func adminTestConfig(listen, serve string) []byte {
	b, _ := json.Marshal(map[string]any{
		"admin": map[string]any{"listen": listen, "config": map[string]any{"persist": false}},
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{
			"srv0": map[string]any{
				"listen":          []string{serve},
				"automatic_https": map[string]any{"disable": true},
				"routes": []any{map[string]any{
					"@id":    "sb",
					"handle": []any{map[string]any{"handler": "static_response", "body": "sandbox route"}},
				}},
			},
		}}},
	})
	return b
}

// adminClient reaches the admin API at a listen address: a unix socket
// ("unix/<path>[|mode]") or a TCP host:port.
func adminClient(listen string) (*http.Client, string) {
	tr := &http.Transport{DisableKeepAlives: true}
	if rest, ok := strings.CutPrefix(listen, "unix/"); ok {
		sock, _, _ := strings.Cut(rest, "|")
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}, "http://localhost"
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}, "http://" + listen
}

func getBody(c *http.Client, url string) (int, string, error) {
	resp, err := c.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

// Moving a node's admin API between the TCP port and the socket changes
// admin.listen alone, through the address it leaves: POST
// /config/admin/listen. install.sh moves a node to the socket this way
// (switch_caddy_admin_to_socket), and the upgrader moves it back to TCP
// before it starts a sandboxd that reaches TCP only (nodeupgrade
// moveCaddyAdminToTCP). Caddy answers the POST, then listens on the new
// address alone, and every route sandboxd wrote stays: traffic still gets
// it, and the admin API still has it by its id. A whole-config load (caddy
// reload) would have replaced it with the Caddyfile's routes.
func TestAdminListenMoveKeepsRoutes(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	plain := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
	for _, toSocket := range []bool{true, false} {
		name := map[bool]string{true: "TCP port to the socket", false: "socket to the TCP port"}[toSocket]
		t.Run(name, func(t *testing.T) {
			// A socket path must fit in sun_path (104 bytes on macOS).
			dir, err := os.MkdirTemp("", "cadm")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			sock := filepath.Join(dir, "admin.sock")
			tcp, serve := freeAddr(t), freeAddr(t)
			from, to := tcp, "unix/"+sock+"|0220"
			if !toSocket {
				from, to = to, tcp
			}
			if err := caddy.Load(adminTestConfig(from, serve), true); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = caddy.Stop() })
			if code, body, err := getBody(plain, "http://"+serve+"/"); err != nil || code != http.StatusOK || body != "sandbox route" {
				t.Fatalf("before the move, traffic got %d %q (%v)", code, body, err)
			}

			fromClient, fromBase := adminClient(from)
			payload, _ := json.Marshal(to)
			req, _ := http.NewRequest(http.MethodPost, fromBase+"/config/admin/listen", bytes.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			resp, err := fromClient.Do(req)
			if err != nil {
				t.Fatalf("move: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("move: %d %s", resp.StatusCode, body)
			}

			if toSocket {
				info, err := os.Stat(sock)
				if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o220 {
					t.Fatalf("admin socket after the move: %v %v, want a socket with mode 0220", info, err)
				}
			}
			toClient, toBase := adminClient(to)
			if code, body, err := getBody(toClient, toBase+"/config/admin/listen"); err != nil || code != http.StatusOK || body != string(payload)+"\n" {
				t.Fatalf("admin at the new address: %d %q (%v)", code, body, err)
			}
			if code, body, err := getBody(toClient, toBase+"/id/sb"); err != nil || code != http.StatusOK || !strings.Contains(body, "sandbox route") {
				t.Fatalf("the sandbox route by its id after the move: %d %q (%v)", code, body, err)
			}
			if code, body, err := getBody(plain, "http://"+serve+"/"); err != nil || code != http.StatusOK || body != "sandbox route" {
				t.Fatalf("after the move, traffic got %d %q (%v)", code, body, err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				code, _, err := getBody(fromClient, fromBase+"/config/")
				if err != nil {
					break // the old address is closed
				}
				if time.Now().After(deadline) {
					t.Fatalf("the old admin address %s still answers (%d) after the move", from, code)
				}
				time.Sleep(50 * time.Millisecond)
			}
			// Moved back to TCP, Caddy leaves no socket file: install.sh
			// reads one there as a node already on the socket.
			for !toSocket {
				if _, err := os.Lstat(sock); os.IsNotExist(err) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the admin socket file is still there after the move back to TCP")
				}
				time.Sleep(50 * time.Millisecond)
			}
		})
	}
}
