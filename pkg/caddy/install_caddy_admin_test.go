package caddy

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

const (
	adminSocketPath   = "/run/aerolvm-caddy/admin.sock"
	adminSocketURL    = "unix://" + adminSocketPath
	adminSocketListen = "unix/" + adminSocketPath + "|0220"
)

// installAdminConsts is install.sh's CADDY_ADMIN_* lines, as it sets them.
func installAdminConsts(t *testing.T, raw string) string {
	t.Helper()
	lines := regexp.MustCompile(`(?m)^CADDY_ADMIN_[A-Z_]+=.*$`).FindAllString(raw, -1)
	if len(lines) == 0 {
		t.Fatal("install.sh sets no CADDY_ADMIN_* constant")
	}
	return strings.Join(lines, "\n") + "\n"
}

func installSource(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// runInstallBash runs script under set -euo pipefail and returns its output.
func runInstallBash(t *testing.T, script string, env ...string) (string, error) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	cmd := exec.Command(bash, "-c", "set -euo pipefail\n"+script)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// A full install points sandboxd and Caddy at the same admin socket, in both
// Caddyfile forms, and names no admin TCP port. The env file's URL is one
// SB_CADDY_ADMIN_URL accepts, and it names the socket the Caddyfile listens
// on.
func TestInstallRendersTheAdminSocket(t *testing.T) {
	for _, tc := range []struct {
		name string
		vars map[string]string
	}{
		{name: "domain mode"},
		{name: "IP mode", vars: map[string]string{"DOMAIN": "", "DNS_PROVIDER": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, cf := renderInstall(t, "../../scripts/install.sh", tc.vars)
			if !strings.Contains(env, "SB_CADDY_ADMIN_URL="+adminSocketURL+"\n") {
				t.Fatalf("env has no socket admin URL:\n%s", env)
			}
			if strings.Count(cf, "\tadmin "+adminSocketListen) != 1 {
				t.Fatalf("Caddyfile does not listen on the admin socket once:\n%s", cf)
			}
			if strings.Contains(env+cf, "2019") {
				t.Fatalf("an admin TCP port is still named:\n%s\n%s", env, cf)
			}
			socket, err := config.CaddyAdminSocket(adminSocketURL)
			if err != nil || socket != strings.TrimPrefix(strings.TrimSuffix(adminSocketListen, "|0220"), "unix/") {
				t.Fatalf("sandboxd reads %q (%v) from the URL; Caddy listens on %q", socket, err, adminSocketListen)
			}
		})
	}
}

// The reference templates in packaging/ name the same socket install.sh
// renders, and no admin TCP port.
func TestPackagingTemplatesUseTheAdminSocket(t *testing.T) {
	for file, want := range map[string]string{
		"../../packaging/Caddyfile.template": "\n    admin " + adminSocketListen + "\n",
		"../../packaging/.env.template":      "\nSB_CADDY_ADMIN_URL=" + adminSocketURL + "\n",
	} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), want) {
			t.Errorf("%s has no %q", file, strings.TrimSpace(want))
		}
		if strings.Contains(string(raw), ":2019") {
			t.Errorf("%s still names the admin TCP port", file)
		}
	}
}

// --config-only restarts nothing, so it keeps the admin address the running
// Caddy listens on: a node still on the TCP port stays there until a full
// run moves it.
func TestInstallResolveCaddyAdmin(t *testing.T) {
	raw := installSource(t)
	funcs := installAdminConsts(t, raw) + installShFunctions(t, raw, "resolve_caddy_admin")
	dir := t.TempDir()
	envFile := filepath.Join(dir, "sandboxd.env")
	for _, tc := range []struct {
		name, configOnly, env string // env "" = no file
		wantURL, wantListen   string
	}{
		{name: "full run, node on the TCP port", configOnly: "false", env: "SB_CADDY_ADMIN_URL=http://127.0.0.1:2019\n", wantURL: adminSocketURL, wantListen: adminSocketListen},
		{name: "full run, new node", configOnly: "false", wantURL: adminSocketURL, wantListen: adminSocketListen},
		{name: "--config-only, node on the TCP port", configOnly: "true", env: "SB_PAT_TOKEN=a\nSB_CADDY_ADMIN_URL=http://127.0.0.1:2019\n", wantURL: "http://127.0.0.1:2019", wantListen: "localhost:2019"},
		{name: "--config-only, node from before the setting", configOnly: "true", env: "SB_PAT_TOKEN=a\n", wantURL: "http://127.0.0.1:2019", wantListen: "localhost:2019"},
		{name: "--config-only, node on the socket", configOnly: "true", env: "SB_CADDY_ADMIN_URL=" + adminSocketURL + "\n", wantURL: adminSocketURL, wantListen: adminSocketListen},
		{name: "--config-only, no env file", configOnly: "true", wantURL: adminSocketURL, wantListen: adminSocketListen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(envFile)
			if tc.env != "" {
				if err := os.WriteFile(envFile, []byte(tc.env), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			out, err := runInstallBash(t, funcs+"CONFIG_ONLY="+tc.configOnly+"\nSANDBOXD_ENV_FILE='"+envFile+"'\n"+
				"resolve_caddy_admin\nprintf '%s\\n%s\\n' \"$CADDY_ADMIN_URL\" \"$CADDY_ADMIN_LISTEN\"\n")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if want := tc.wantURL + "\n" + tc.wantListen + "\n"; out != want {
				t.Fatalf("resolved\n%s\nwant\n%s", out, want)
			}
		})
	}
}

// Caddy's unit makes the socket's folder at every start, with the group of
// the node's privilege mode; a node left on the TCP port gets no such line.
func TestInstallCaddyAdminDropIn(t *testing.T) {
	raw := installSource(t)
	dir := t.TempDir()
	funcs := strings.ReplaceAll(installAdminConsts(t, raw)+
		installShFunctions(t, raw, "caddy_admin_socket_group", "write_caddy_systemd_dropin"), "/etc/systemd", dir)
	dropIn := filepath.Join(dir, "system", "caddy.service.d", "override.conf")
	const envLine = "EnvironmentFile=/etc/default/caddy\n"
	mkdir := func(group string) string {
		return "ExecStartPre=+/usr/bin/install -d -o caddy -g " + group + " -m 2750 /run/aerolvm-caddy\n"
	}
	for _, tc := range []struct {
		name, mode, dns, s3, url string
		want                     string // "" = no file
	}{
		{name: "single", mode: "single", s3: "false", url: adminSocketURL, want: "[Service]\n" + mkdir("caddy")},
		{name: "split", mode: "split", s3: "false", url: adminSocketURL, want: "[Service]\n" + mkdir("aerolvm")},
		{name: "split with a DNS provider", mode: "split", dns: "cloudflare", s3: "false", url: adminSocketURL, want: "[Service]\n" + envLine + mkdir("aerolvm")},
		{name: "single with S3 storage", mode: "single", s3: "true", url: adminSocketURL, want: "[Service]\n" + envLine + mkdir("caddy")},
		{name: "--config-only on the TCP port", mode: "single", s3: "false", url: "http://127.0.0.1:2019"},
		{name: "--config-only on the TCP port, DNS provider", mode: "single", dns: "cloudflare", s3: "false", url: "http://127.0.0.1:2019", want: "[Service]\n" + envLine},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(dropIn)
			out, err := runInstallBash(t, funcs+"PRIVILEGE_MODE="+tc.mode+"\nROOTD_SOCKET_GROUP=aerolvm\nDNS_PROVIDER='"+tc.dns+
				"'\nCADDY_STORAGE_S3="+tc.s3+"\nCADDY_ADMIN_URL='"+tc.url+"'\nwrite_caddy_systemd_dropin\n")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			got, err := os.ReadFile(dropIn)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("a drop-in was written:\n%s", got)
				}
				return
			}
			if err != nil || string(got) != tc.want {
				t.Fatalf("drop-in (%v):\n%s\nwant:\n%s", err, got, tc.want)
			}
		})
	}
}

// makeSocket leaves a unix socket file at path that nothing listens on: what
// [[ -S ]] sees once Caddy listens there.
func makeSocket(t *testing.T, path string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()
}

// A full run moves a running Caddy onto the socket before sandboxd restarts
// onto it: a reload through the old port, else a restart. A Caddy already
// on the socket, or not running, is left alone; the folder (and a socket
// already there) always gets the group of the run's privilege mode.
func TestInstallSwitchesCaddyAdminToTheSocket(t *testing.T) {
	raw := installSource(t)
	dir := adminSocketDir(t)
	socketDir := filepath.Join(dir, "adm")
	socket := filepath.Join(socketDir, "admin.sock")
	ready := filepath.Join(dir, "ready.sock")
	makeSocket(t, ready)
	funcs := strings.ReplaceAll(installAdminConsts(t, raw), "/run/aerolvm-caddy", socketDir) +
		installShFunctions(t, raw, "caddy_admin_socket_group", "prepare_caddy_admin_socket_dir", "switch_caddy_admin_to_socket")
	const stubs = `
install() { echo "install $*" >>"$LOG"; command mkdir -p "${@: -1}"; }
chgrp() { echo "chgrp $*" >>"$LOG"; }
sleep() { :; }
systemctl() {
	echo "systemctl $*" >>"$LOG"
	[[ "$*" != "is-active --quiet caddy" || "$CADDY_ACTIVE" == true ]]
}
caddy() {
	echo "caddy $*" >>"$LOG"
	if [[ "$RELOAD_MAKES_SOCKET" == true ]]; then
		ln -s "$READY" "$CADDY_ADMIN_SOCKET"
	fi
	return "$RELOAD_RC"
}
`
	reload := "caddy reload --config /etc/caddy/Caddyfile --address localhost:2019 --force\n"
	for _, tc := range []struct {
		name, mode, url  string
		active, onSocket bool
		makes            bool
		rc               string
		want             string // the log
		warn             bool
	}{
		{name: "node left on the TCP port", mode: "single", url: "http://127.0.0.1:2019", active: true, rc: "0", want: ""},
		{name: "Caddy stopped", mode: "single", url: adminSocketURL, rc: "0",
			want: "install -d -o caddy -g caddy -m 2750 SOCKDIR\nchgrp caddy SOCKDIR\nsystemctl is-active --quiet caddy\n"},
		{name: "already on the socket", mode: "single", url: adminSocketURL, active: true, onSocket: true, rc: "0",
			want: "install -d -o caddy -g caddy -m 2750 SOCKDIR\nchgrp caddy SOCKDIR\nchgrp caddy SOCKET\n"},
		{name: "already on the socket, now split", mode: "split", url: adminSocketURL, active: true, onSocket: true, rc: "0",
			want: "install -d -o caddy -g aerolvm -m 2750 SOCKDIR\nchgrp aerolvm SOCKDIR\nchgrp aerolvm SOCKET\n"},
		{name: "reload moves it", mode: "split", url: adminSocketURL, active: true, makes: true, rc: "0",
			want: "install -d -o caddy -g aerolvm -m 2750 SOCKDIR\nchgrp aerolvm SOCKDIR\nsystemctl is-active --quiet caddy\n" + reload},
		{name: "reload fails: restart", mode: "single", url: adminSocketURL, active: true, rc: "1", warn: true,
			want: "install -d -o caddy -g caddy -m 2750 SOCKDIR\nchgrp caddy SOCKDIR\nsystemctl is-active --quiet caddy\n" + reload + "systemctl restart caddy\n"},
		{name: "reload leaves no socket: restart", mode: "single", url: adminSocketURL, active: true, rc: "0", warn: true,
			want: "install -d -o caddy -g caddy -m 2750 SOCKDIR\nchgrp caddy SOCKDIR\nsystemctl is-active --quiet caddy\n" + reload + "systemctl restart caddy\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.RemoveAll(socketDir)
			if tc.onSocket {
				if err := os.MkdirAll(socketDir, 0o755); err != nil {
					t.Fatal(err)
				}
				makeSocket(t, socket)
			}
			log := filepath.Join(t.TempDir(), "calls.log")
			if err := os.WriteFile(log, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			yes := func(b bool) string {
				if b {
					return "true"
				}
				return "false"
			}
			out, err := runInstallBash(t, funcs+stubs+"PRIVILEGE_MODE="+tc.mode+"\nROOTD_SOCKET_GROUP=aerolvm\nCADDYFILE_PATH=/etc/caddy/Caddyfile\n"+
				"CADDY_ADMIN_URL='"+tc.url+"'\nswitch_caddy_admin_to_socket\n",
				"LOG="+log, "READY="+ready, "CADDY_ACTIVE="+yes(tc.active), "RELOAD_MAKES_SOCKET="+yes(tc.makes), "RELOAD_RC="+tc.rc)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			calls, _ := os.ReadFile(log)
			want := strings.NewReplacer("SOCKDIR", socketDir, "SOCKET", socket).Replace(tc.want)
			if string(calls) != want {
				t.Fatalf("calls:\n%s\nwant:\n%s", calls, want)
			}
			if got := strings.Contains(out, "warning: caddy reload did not bring up"); got != tc.warn {
				t.Fatalf("warning printed = %v, want %v:\n%s", got, tc.warn, out)
			}
		})
	}
}

// The switch runs after the units are reloaded (a restart then reads the
// new drop-in) and before anything restarts sandboxd onto the socket; and
// --config-only resolves the address before it writes sandboxd.env, which
// resolve_caddy_admin reads.
func TestInstallCaddyAdminSteps(t *testing.T) {
	src := installSource(t)
	order := func(t *testing.T, from int, steps ...string) {
		t.Helper()
		at := from
		for _, step := range steps {
			i := strings.Index(src[at:], step)
			if i < 0 {
				t.Fatalf("%q is missing or out of order (after offset %d)", step, at)
			}
			// Keep a step's last newline: the next step starts with one.
			at += i + len(strings.TrimSuffix(step, "\n"))
		}
	}
	main := strings.Index(src, "\nrecord_sandboxd_state\ninstall_binaries\nmark_switch_back\nwrite_environment\n")
	if main < 0 {
		t.Fatal("no main install flow")
	}
	order(t, main, "\nwrite_caddy_systemd_dropin\n", "\nwrite_caddyfile\n", "\nsystemctl daemon-reload\n",
		"\nswitch_caddy_admin_to_socket\n", "\nrestart_split_services\n", "\nhand_off_to_upgrader\n",
		"\n\trestart_sandboxd_if_reconfigured\n", "systemctl enable --now caddy sandboxd")
	if strings.Count(src, "\nswitch_caddy_admin_to_socket\n") != 1 {
		t.Fatal("the switch runs other than once, in the main flow")
	}
	cfgOnly := strings.Index(src, "\napply_config_only() {\n")
	if cfgOnly < 0 {
		t.Fatal("no apply_config_only")
	}
	order(t, cfgOnly, "\t\tresolve_caddy_admin\n\t\twrite_environment\n", "\t\twrite_caddy_systemd_dropin\n", "\t\twrite_caddyfile\n")
	if strings.Contains(installShFunctions(t, src, "apply_config_only"), "switch_caddy_admin_to_socket") {
		t.Fatal("--config-only must not move Caddy: it restarts nothing")
	}
}

// A node already rendered: --config-only keeps the admin address its
// sandboxd.env names, and so does the Caddyfile it writes.
func TestInstallConfigOnlyKeepsTheAdminAddress(t *testing.T) {
	for _, tc := range []struct {
		name, env, wantURL, wantAdmin string
	}{
		{name: "on the TCP port", env: "SB_PAT_TOKEN=kept-pat\nSB_CADDY_ADMIN_URL=http://127.0.0.1:2019\n", wantURL: "http://127.0.0.1:2019", wantAdmin: "localhost:2019"},
		{name: "on the socket", env: "SB_PAT_TOKEN=kept-pat\nSB_CADDY_ADMIN_URL=" + adminSocketURL + "\n", wantURL: adminSocketURL, wantAdmin: adminSocketListen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRunRig(t)
			installedNode(r, "{\n  \"format\": 1,\n  \"public_host\": \"203.0.113.9\",\n  \"node_name\": \"edge-1\",\n  \"install_prefix\": \""+r.path("bin")+"\"\n}")
			r.write("sandboxd/sandboxd.env", tc.env, 0o600)
			out, err := r.run(r.env("CADDY_ACTIVE=true"), "--config-only")
			if err != nil {
				t.Fatalf("install.sh --config-only: %v\n%s", err, out)
			}
			if env := r.read("sandboxd/sandboxd.env"); !strings.Contains(env, "SB_CADDY_ADMIN_URL="+tc.wantURL+"\n") {
				t.Fatalf("env:\n%s", env)
			}
			if cf := r.read("caddy/Caddyfile"); !strings.Contains(cf, "\tadmin "+tc.wantAdmin+"\n") {
				t.Fatalf("Caddyfile:\n%s", cf)
			}
			calls := r.calls()
			if strings.Contains(calls, "prepare_caddy_admin_socket_dir") || strings.Contains(calls, "systemctl restart caddy") {
				t.Fatalf("--config-only moved Caddy; calls:\n%s", calls)
			}
		})
	}
}
