package nodeupgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/scripts"
)

// A script that knows these flags, as install.sh's NODE_SETTINGS table and
// case arms spell them.
const fakeInstallSh = "#!/usr/bin/env bash\nNODE_SETTINGS=(\n" +
	"\tDOMAIN:--domain:string\n" +
	"\tNODE_NAME:--node-name:string\n" +
	"\tIDLE_TIMEOUT_MIN:--idle-timeout-min:string\n" +
	"\tWITH_GVISOR:--with-gvisor:bool\n" +
	"\tWITH_ISOLATE:--with-isolate:bool\n" +
	"\tINGRESS_PROXY_ROUTING:--ingress-proxy-routing:auto\n" +
	")\nwhile [[ $# -gt 0 ]]; do\n\tcase \"$1\" in\n" +
	"\t\t--domain)\n\t\t\tshift 2 ;;\n" +
	"\t\t--node-name)\n\t\t\tshift 2 ;;\n" +
	"\t\t--with-gvisor)\n\t\t\tshift ;;\n" +
	"\t\t--with-isolate)\n\t\t\tshift ;;\n" +
	"\t\t--ingress-proxy-routing)\n\t\t\tshift ;;\n" +
	"\t\t--idle-timeout-min)\n\t\t\tshift 2 ;;\n" +
	"\t\t*)\n\t\t\tshift ;;\n" +
	"\tesac\ndone\n"

// host apply passes node.json's settings to install.sh --config-only as
// separate arguments (§8): a value with spaces, quotes or shell syntax is
// one argument and is never interpreted.
func TestHostApplyPassesNodeSettingsAsSeparateArguments(t *testing.T) {
	dir := t.TempDir()
	node := filepath.Join(dir, "node.json")
	writeFile(t, node, []byte(`{
  "format": 1,
  "domain": "sb.example.com",
  "node_name": "edge 1; rm -rf / \"$(id)\"",
  "with_gvisor": true,
  "with_isolate": false,
  "idle_timeout_min": 30,
  "unknown_to_this_script": "x",
  "public_host": ""
}`))
	var got []string
	h := &argHost{run: func(name string, args ...string) ([]byte, error) {
		got = append([]string{name}, args...)
		// The script is a real file while it runs.
		if b, err := os.ReadFile(args[0]); err != nil || string(b) != fakeInstallSh {
			t.Fatalf("script file: %q %v", b, err)
		}
		return []byte("re-rendered\n"), nil
	}}
	var out bytes.Buffer
	state := filepath.Join(dir, "upgrade")
	if err := HostApply(context.Background(), HostApplyOptions{Script: []byte(fakeInstallSh), NodeJSON: node, StateDir: state, Host: h, Out: &out}); err != nil {
		t.Fatal(err)
	}
	want := []string{"bash", "", "--config-only", "--domain", "sb.example.com", "--idle-timeout-min", "30",
		"--node-name", "edge 1; rm -rf / \"$(id)\"", "--with-gvisor"}
	got[1] = ""
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("args =\n%q\nwant\n%q", got, want)
	}
	if out.String() != "re-rendered\n" {
		t.Fatalf("output = %q", out.String())
	}
	if InstalledHostSetup(state, "") != sum([]byte(fakeInstallSh)) {
		t.Fatal("the applied script's hash was not recorded")
	}
	left, _ := filepath.Glob(filepath.Join(state, "install-*.sh"))
	if len(left) != 0 {
		t.Fatalf("the script file was left behind: %v", left)
	}
}

// The real thing: bash runs the written script, and each argument arrives
// as itself.
func TestHostApplyRunsTheScriptWithBash(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found")
	}
	dir := t.TempDir()
	node := filepath.Join(dir, "node.json")
	writeFile(t, node, []byte(`{"format": 1, "node_name": "a b $(c)"}`))
	// It prints its arguments before its flag loop consumes them.
	script := "#!/usr/bin/env bash\nprintf '[%s]' \"$@\" > " + filepath.Join(dir, "argv") + "\n" + strings.TrimPrefix(fakeInstallSh, "#!/usr/bin/env bash\n")
	if err := HostApply(context.Background(), HostApplyOptions{Script: []byte(script), NodeJSON: node, StateDir: filepath.Join(dir, "upgrade"), Host: &SystemHost{}}); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dir, "argv")); got != "[--config-only][--node-name][a b $(c)]" {
		t.Fatalf("argv = %s", got)
	}
}

// A saved value goes on the command line only in the shape its flag takes,
// read from the flag's case arm the way install.sh's parser reads it. A
// switch's false is left out on purpose, and so is "auto" for a setting
// whose NODE_SETTINGS kind is auto: leaving the switch out means the same.
// A switch takes "true" and "false" as text too, because install.sh's
// reader does. Any other value the flag cannot carry fails, "auto" for a
// bool setting included, as install.sh's reader refuses it: with
// --node-json <other path> install.sh never reads that file, and a value
// left out would be lost without a word.
func TestNodeSettingsArgsFollowTheFlagShape(t *testing.T) {
	cases := []struct {
		name    string
		node    string
		want    []string
		wantErr string
	}{
		{name: "switch on", node: `{"with_gvisor": true}`, want: []string{"--with-gvisor"}},
		{name: "switch off", node: `{"with_gvisor": false}`},
		{name: "auto switch", node: `{"ingress_proxy_routing": "auto"}`},
		{name: "auto switch set", node: `{"ingress_proxy_routing": true}`, want: []string{"--ingress-proxy-routing"}},
		{name: "auto for a bool switch", node: `{"with_isolate": "auto"}`, wantErr: `with_isolate is a switch: it takes true or false, not "auto"`},
		{name: "value", node: `{"domain": "sb.example.com"}`, want: []string{"--domain", "sb.example.com"}},
		{name: "value auto is text", node: `{"domain": "auto"}`, want: []string{"--domain", "auto"}},
		{name: "number", node: `{"idle_timeout_min": 0}`, want: []string{"--idle-timeout-min", "0"}},
		{name: "empty value", node: `{"domain": "", "with_gvisor": ""}`},
		{name: "null", node: `{"domain": null, "with_gvisor": null}`},
		// install.sh's reader drops the quotes before it checks a switch, so
		// a hand-edited "true" or "false" works there; an upgrade must not
		// start failing on it.
		{name: "switch on as text", node: `{"with_gvisor": "true"}`, want: []string{"--with-gvisor"}},
		{name: "switch off as text", node: `{"with_gvisor": "false"}`},
		{name: "text for a switch", node: `{"with_gvisor": "yes"}`, wantErr: `with_gvisor is a switch: it takes true or false, not "yes"`},
		{name: "switch text is exact", node: `{"with_gvisor": "True"}`, wantErr: `with_gvisor is a switch: it takes true or false, not "True"`},
		{name: "number for a switch", node: `{"with_gvisor": 1}`, wantErr: "with_gvisor is a switch: it takes true or false, not 1"},
		{name: "true for a value flag", node: `{"domain": true}`, wantErr: "domain takes a value, not true"},
		{name: "false for a value flag", node: `{"domain": false}`, wantErr: "domain takes a value, not false"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := filepath.Join(t.TempDir(), "other.json")
			writeFile(t, node, []byte(tc.node))
			got, err := nodeSettingsArgs(node, []byte(fakeInstallSh))
			if tc.wantErr != "" {
				if err == nil || err.Error() != node+": "+tc.wantErr {
					t.Fatalf("args = %q, err = %v, want error %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(got, "\x00") != strings.Join(tc.want, "\x00") {
				t.Fatalf("args = %q, want %q", got, tc.want)
			}
		})
	}
}

// Every setting install.sh saves has a flag whose arm matches its kind: a
// string takes a value, a bool or auto setting is a switch. host apply reads
// the shape from the arm, so this keeps the arm and the kind in step.
func TestInstallShSettingFlagsMatchTheirKinds(t *testing.T) {
	entries := nodeSettingRe.FindAllSubmatch(scripts.InstallSh, -1)
	if len(entries) < 20 {
		t.Fatalf("found %d NODE_SETTINGS entries; did the table's format change?", len(entries))
	}
	for _, e := range entries {
		flag, kind := string(e[1]), string(e[2])
		arm, ok := flagArm(scripts.InstallSh, flag)
		if !ok {
			t.Errorf("%s: install.sh has no case arm for it", flag)
			continue
		}
		if takes := strings.Contains(arm, "shift 2"); takes != (kind == "string") {
			t.Errorf("%s: kind %s, but its arm takes a value = %v", flag, kind, takes)
		}
	}
}

// releasedNodeSettings lists every setting install.sh saves, with its kind
// and the first release that saved it ("next" for one not released yet);
// its header says how to keep it up to date.
const releasedNodeSettings = "testdata/released-node-settings.txt"

// releaseRe is a release in releasedNodeSettings: a tag, or "next".
var releaseRe = regexp.MustCompile(`^(v[0-9]+\.[0-9]+\.[0-9]+|next)$`)

// An upgrade runs the new release's install.sh, through host apply, on a
// node.json an older release wrote. So every setting a release ever saved
// must still be in NODE_SETTINGS with the same kind: a new kind could make
// the old values fail host apply on that node's upgrade, and a dropped key
// is ignored, so the node would lose that setting. Same kind is enough:
// TestHostApplyArgsParseInTheRealInstallSh passes every value a kind saves.
// Every setting in NODE_SETTINGS must be listed too, so a new one cannot
// ship without the check.
func TestReleasedNodeSettingsKeepTheirKind(t *testing.T) {
	head := map[string]string{}
	for _, e := range nodeSettingRe.FindAllSubmatch(scripts.InstallSh, -1) {
		head[strings.ReplaceAll(strings.TrimPrefix(string(e[1]), "--"), "-", "_")] = string(e[2])
	}
	listed := 0
	seen := map[string]bool{}
	for i, line := range strings.Split(readFile(t, releasedNodeSettings), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) < 3 || !releaseRe.MatchString(f[2]) || (len(f) > 3 && (f[3] != "handled:" || len(f) == 4)) {
			t.Fatalf("%s line %d: want <key> <kind> <release or next> [handled: <how>], got %q", releasedNodeSettings, i+1, line)
		}
		listed++
		key, kind, since := f[0], f[1], f[2]
		seen[key] = true
		if len(f) > 3 {
			continue // its line says how old values are taken
		}
		switch got, ok := head[key]; {
		case !ok:
			t.Errorf("%s, saved since %s, is gone from install.sh's NODE_SETTINGS: a node that saved it would lose it on upgrade. Keep it, or see %s", key, since, releasedNodeSettings)
		case got != kind:
			t.Errorf("%s was saved as %s since %s, but install.sh's NODE_SETTINGS now says %s: old values could fail that node's upgrade. Keep the kind, or see %s", key, kind, since, got, releasedNodeSettings)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(head)) {
		if !seen[key] {
			t.Errorf("%s is in install.sh's NODE_SETTINGS but not in %s: add the line %q", key, releasedNodeSettings, key+" "+head[key]+" next")
		}
	}
	// v0.7.9's install.sh alone saves 35: fewer means the file was cut.
	if listed < 35 {
		t.Fatalf("%s lists %d settings, want at least 35", releasedNodeSettings, listed)
	}
}

// The live failure: node.json as install.sh writes it on a --domain node,
// ingress_proxy_routing saved as "auto", went to install.sh as
// "--ingress-proxy-routing auto" and stopped it at "Unknown argument: auto".
// Every saved setting goes through the real script's flag parser here;
// --help after them stops the script once the parser has taken them all.
// The tools that could install anything are stubs, should --help ever stop
// stopping it.
func TestHostApplyArgsParseInTheRealInstallSh(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found")
	}
	stubs := t.TempDir()
	for _, tool := range []string{"curl", "wget", "launchctl", "systemctl", "apt-get", "sudo", "docker", "brew", "go", "tar", "unzip"} {
		writeFile(t, filepath.Join(stubs, tool), []byte("#!/bin/sh\necho \"blocked: $0\" >&2\nexit 97\n"))
		if err := os.Chmod(filepath.Join(stubs, tool), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Every value write_node_settings saves for each kind: a string kind as
	// text ("" when unset), a bool as true or false, an auto as "auto", true
	// or false. None may fail host apply, or an upgrade fails on that node.
	for _, tc := range []struct{ name, str, boolean, auto string }{
		{name: "auto", str: `"x"`, boolean: "true", auto: `"auto"`},
		{name: "on", str: `"x"`, boolean: "true", auto: "true"},
		{name: "off", str: `""`, boolean: "false", auto: "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var b strings.Builder
			b.WriteString(`{"format": 1`)
			for _, e := range nodeSettingRe.FindAllSubmatch(scripts.InstallSh, -1) {
				key := strings.ReplaceAll(strings.TrimPrefix(string(e[1]), "--"), "-", "_")
				value := tc.str
				switch string(e[2]) {
				case "bool":
					value = tc.boolean
				case "auto":
					value = tc.auto
				}
				fmt.Fprintf(&b, ",\n  %q: %s", key, value)
			}
			b.WriteString("\n}\n")
			node := filepath.Join(dir, "node.json")
			writeFile(t, node, []byte(b.String()))
			args, err := nodeSettingsArgs(node, scripts.InstallSh)
			if err != nil {
				t.Fatal(err)
			}
			script := filepath.Join(dir, "install.sh")
			writeFile(t, script, scripts.InstallSh)
			cmd := exec.Command("bash", append(append([]string{script, "--config-only"}, args...), "--help")...)
			cmd.Dir = dir
			cmd.Env = []string{"HOME=" + dir, "PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH")}
			out, err := cmd.CombinedOutput()
			if err != nil || strings.Contains(string(out), "Unknown argument") || !strings.Contains(string(out), "Usage: install.sh") {
				t.Fatalf("install.sh --config-only %q --help = %v:\n%s", args, err, tailLines(string(out), 5))
			}
		})
	}
}

// tailLines is the last n lines of s.
func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func TestHostApplyFailures(t *testing.T) {
	dir := t.TempDir()
	ok := &argHost{run: func(string, ...string) ([]byte, error) { return nil, nil }}
	cases := []struct {
		name string
		node string // "" leaves node.json absent
		host Host
		opts func(o *HostApplyOptions)
		want string
	}{
		{name: "no script", opts: func(o *HostApplyOptions) { o.Script = nil }, host: ok, want: "no install.sh"},
		{name: "script fails", host: &argHost{run: func(string, ...string) ([]byte, error) {
			return []byte("refusing: no sandboxd.env"), errors.New("exit status 1")
		}}, want: "refusing: no sandboxd.env"},
		{name: "broken node.json", node: "{", host: ok, want: "unexpected EOF"},
		{name: "bad key", node: `{"Domain": "x"}`, host: ok, want: "not a setting name"},
		{name: "control character", node: `{"domain": "a\nb"}`, host: ok, want: "control character"},
		{name: "fraction", node: `{"idle_timeout_min": 1.5}`, host: ok, want: "whole number"},
		{name: "a list", node: `{"domain": ["a"]}`, host: ok, want: "not a string, number"},
		{name: "state dir is a file", host: ok, opts: func(o *HostApplyOptions) {
			writeFile(t, filepath.Join(dir, "afile"), []byte("x"))
			o.StateDir = filepath.Join(dir, "afile")
		}, want: "not a directory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := filepath.Join(t.TempDir(), "node.json")
			if tc.node != "" {
				writeFile(t, node, []byte(tc.node))
			}
			o := HostApplyOptions{Script: []byte(fakeInstallSh), NodeJSON: node, StateDir: filepath.Join(t.TempDir(), "u"), Host: tc.host}
			if tc.opts != nil {
				tc.opts(&o)
			}
			err := HostApply(context.Background(), o)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// No node.json: no flags; install.sh reads sandboxd.env back itself.
	var args []string
	h := &argHost{run: func(_ string, a ...string) ([]byte, error) { args = a; return nil, nil }}
	if err := HostApply(context.Background(), HostApplyOptions{Script: []byte(fakeInstallSh), NodeJSON: filepath.Join(dir, "none.json"), StateDir: filepath.Join(dir, "u2"), Host: h}); err != nil {
		t.Fatal(err)
	}
	if len(args) != 2 || args[1] != "--config-only" {
		t.Fatalf("args = %q", args)
	}
	if _, err := nodeSettingsArgs(dir, []byte(fakeInstallSh)); err == nil {
		t.Fatal("read a directory as node.json")
	}
}

// argHost is a Host whose Run is a function; the rest is unused here.
type argHost struct {
	fakeHost
	run func(name string, args ...string) ([]byte, error)
}

func (h *argHost) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	return h.run(name, args...)
}

// Launch starts the upgrader in its own transient unit, every value a
// separate argument.
func TestLaunchStartsTheUpgraderUnderSystemdRun(t *testing.T) {
	var name string
	var args []string
	h := &argHost{run: func(n string, a ...string) ([]byte, error) { name, args = n, a; return nil, nil }}
	req := Request{Version: "v0.6.12", SHA256: map[string]string{"sandboxd": strings.Repeat("a", 64), "toolboxd": strings.Repeat("b", 64)}, From: "/srv/rel ease", Op: "op-7"}
	op, err := Launch(context.Background(), h, "/usr/local/bin/sandboxd", req)
	if err != nil || op != "op-7" {
		t.Fatalf("%q %v", op, err)
	}
	want := []string{"--unit=aerolvm-upgrade-op-7", "--description=AerolVM node upgrade op-7", "--collect", "--quiet", "--",
		"/usr/local/bin/sandboxd", "upgrade", "node", "v0.6.12",
		"--sha256", "sandboxd=" + strings.Repeat("a", 64), "--sha256", "toolboxd=" + strings.Repeat("b", 64),
		"--from", "/srv/rel ease", "--op", "op-7"}
	if name != "systemd-run" || strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("%s %q", name, args)
	}
	// An op ID is made up when none is given.
	req.Op = ""
	if op, err := Launch(context.Background(), h, "/usr/local/bin/sandboxd", req); err != nil || !opRe.MatchString(op) {
		t.Fatalf("generated op %q %v", op, err)
	}
	if _, err := Launch(context.Background(), h, "sandboxd", req); err == nil {
		t.Fatal("a relative binary was launched")
	}
	if _, err := Launch(context.Background(), h, "/x", Request{Version: "v1"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("an invalid request was launched: %v", err)
	}
	failing := &argHost{run: func(string, ...string) ([]byte, error) { return []byte("unit exists"), errors.New("exit 1") }}
	if _, err := Launch(context.Background(), failing, "/x", Request{Version: "v1.0.0", Rollback: true, Op: "o"}); err == nil || !strings.Contains(err.Error(), "unit exists") {
		t.Fatalf("systemd-run failure: %v", err)
	}
}
