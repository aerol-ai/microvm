package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseImageConfig(t *testing.T) {
	good := `{"architecture":"amd64","os":"linux","config":{"Entrypoint":["/bin/server"],"Cmd":["--port","8080"],` +
		`"Env":["PATH=/opt/bin:/bin","A=1"],"WorkingDir":"srv/app/","User":"app:app","Labels":{"x":"y"}},"rootfs":{"type":"layers"}}`
	c, err := parseImageConfig([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	want := imageConfig{Entrypoint: []string{"/bin/server"}, Cmd: []string{"--port", "8080"}, Env: []string{"PATH=/opt/bin:/bin", "A=1"},
		WorkingDir: "/srv/app", User: "app:app"}
	if fmt.Sprint(c) != fmt.Sprint(want) {
		t.Fatalf("parseImageConfig = %+v, want %+v (WorkingDir made absolute, as Docker does)", c, want)
	}
	// A config with no "config" (scratch images, the test fixture) runs
	// nothing of its own.
	if c, err := parseImageConfig([]byte(`{"os":"linux"}`)); err != nil || fmt.Sprint(c) != fmt.Sprint(imageConfig{}) {
		t.Fatalf("no config = %+v, %v", c, err)
	}
	many := func(n int, s string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = s
		}
		return strings.Join(parts, ",")
	}
	for _, tc := range []struct{ raw, want string }{
		{`not json`, "not an image config"},
		{`{"config":{"Env":["NOEQUALS"]}}`, "Env: entry 0 is not NAME=value"},
		{`{"config":{"Env":["A=1","=x"]}}`, "Env: entry 1 is not NAME=value"},
		{`{"config":{"Env":["A=\u0000"]}}`, "Env: entry 0 is not NAME=value"},
		{`{"config":{"Cmd":["sh","a\u0000b"]}}`, "argument 1 holds a NUL"},
		{`{"config":{"Entrypoint":[` + many(maxImageArgs+1, `"a"`) + `]}}`, "arguments, at most"},
		{`{"config":{"Env":[` + many(maxImageEnv+1, `"A=1"`) + `]}}`, "entries, at most"},
		{`{"config":{"Env":["A=` + strings.Repeat("x", maxImageEnvSize) + `"]}}`, "bytes, at most"},
		{`{"config":{"User":"a\u0000"}}`, "WorkingDir or User"},
		{`{"config":{"WorkingDir":"/a\u0000"}}`, "WorkingDir or User"},
		{`{"config":{"User":"` + strings.Repeat("u", maxImageUser+1) + `"}}`, "WorkingDir or User"},
	} {
		if _, err := parseImageConfig([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseImageConfig(%.60s) = %v, want %q", tc.raw, err, tc.want)
		}
	}
}

// The program's environment: the image's Env reaches it, but never a name
// the init sets (the measured profile, the KMS identity), a name the host
// may set, or any of AerolVM's own names (SB_, AEROLVM_, any case); HOME,
// TERM and PATH are the image's when it sets them, else the user's home;
// each name once.
func TestAgentEnvWithTheImage(t *testing.T) {
	img := imageConfig{Env: []string{"PATH=/opt/bin:/bin", "FOO=1", "SB_TOOLBOX_PROFILE=open", "SB_TOOLBOX_TOKEN=img",
		"SB_TOOLBOX_ANYTHING=x", "SB_TOOLBOX_MAIN_USER=0:0", "SB_POOL_PARKED=1", "SB_POD_MODE=1", "aerolvm_export=1",
		"AEROLVM_EGRESS_CA=/x.pem", "Sb_Ready_Socket=/s", "SBX=kept", "AWS_ROLE_ARN=arn:aws:iam::999999999999:role/other", "FOO=2", "BAR=b=c"},
		User: "app"}
	u := execUser{uid: 1000, gid: 1000, groups: []uint32{27, 100}, home: "/home/app", named: true}
	c := bootConfig{Profile: "sealed", AgentEnv: map[string]string{"SB_TOOLBOX_TOKEN": "t", "SB_TOOLBOX_PORT": "2280"}}
	want := []string{"HOME=/home/app", "TERM=linux", "PATH=/opt/bin:/bin", "SB_TOOLBOX_PROFILE=sealed",
		"FOO=2", "SBX=kept", "AWS_ROLE_ARN=arn:aws:iam::999999999999:role/other", "BAR=b=c",
		"SB_TOOLBOX_PORT=2280", "SB_TOOLBOX_TOKEN=t", "SB_TOOLBOX_MAIN_USER=1000:1000:27,100"}
	if got := c.agentEnv(img, u); !slices.Equal(got, want) {
		t.Fatalf("agentEnv =\n%v\nwant\n%v", got, want)
	}
	// No User named: no switch, root's home.
	if got := c.agentEnv(imageConfig{}, execUser{home: "/root"}); got[0] != "HOME=/root" || slices.ContainsFunc(got, func(kv string) bool {
		return strings.HasPrefix(kv, mainUserEnv+"=")
	}) {
		t.Fatalf("agentEnv with no User = %v", got)
	}
	// With KMS the identity is the measured one, whatever the image says.
	c.KMS = &bootKMS{RoleARN: "arn:aws:iam::111122223333:role/team-acme", Region: "eu-west-1"}
	got := c.agentEnv(img, u)
	seen := map[string]bool{}
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		if seen[k] {
			t.Errorf("%s set twice: %v", k, got)
		}
		seen[k] = true
		if k == "AWS_ROLE_ARN" && v != c.KMS.RoleARN {
			t.Errorf("AWS_ROLE_ARN=%s, not the measured role", v)
		}
	}
	// HOME and TERM from the image.
	if got := (bootConfig{Profile: "open"}).agentEnv(imageConfig{Env: []string{"HOME=/home/app", "TERM=xterm"}}, execUser{home: "/root"}); got[0] != "HOME=/home/app" || got[1] != "TERM=xterm" || got[2] != agentPATH {
		t.Errorf("agentEnv = %v", got)
	}
}

func TestProgram(t *testing.T) {
	img := imageConfig{Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"nginx", "-g", "daemon off;"}, WorkingDir: "/srv"}
	c := bootConfig{Profile: "open"}
	p := c.program(img, execUser{})
	if !slices.Equal(p.argv, []string{agentPath, "/docker-entrypoint.sh", "nginx", "-g", "daemon off;"}) || p.dir != "/srv" ||
		!slices.Equal(p.env, c.agentEnv(img, execUser{})) {
		t.Fatalf("program = %+v", p)
	}
	// container_command is the whole argv: it replaces Entrypoint and Cmd.
	c.Command = []string{"/http-echo", "-listen=:8080"}
	if p := c.program(img, execUser{}); !slices.Equal(p.argv, []string{agentPath, "/http-echo", "-listen=:8080"}) || p.dir != "/srv" {
		t.Fatalf("program with a command = %+v", p)
	}
	// An image with no command and no container_command: the agent alone.
	if p := (bootConfig{}).program(imageConfig{}, execUser{}); !slices.Equal(p.argv, []string{agentPath}) || p.dir != "" {
		t.Fatalf("program of nothing = %+v", p)
	}
	// The command handed over is BOOT's own slice's copy, never shared
	// with the image's.
	img.Entrypoint = append(make([]string, 0, 8), "/e")
	_ = (bootConfig{}).program(img, execUser{})
	if len(img.Entrypoint) != 1 {
		t.Error("program grew the image's Entrypoint")
	}
}

func TestImageConfigSavedForLaterStarts(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if c, note := loadImageConfig(root); fmt.Sprint(c) != fmt.Sprint(imageConfig{}) || !strings.Contains(note, "no image config saved at /etc/aerolvm/image-config.json") {
		t.Fatalf("nothing saved: %+v, %q", c, note)
	}
	img := imageConfig{Entrypoint: []string{"/e"}, Cmd: []string{"c"}, Env: []string{"A=1"}, WorkingDir: "/w", User: "1000:1000"}
	if err := saveImageConfig(root, img); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "etc", "aerolvm", "image-config.json")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("saved file: %v, %v", fi, err)
	}
	if c, note := loadImageConfig(root); fmt.Sprint(c) != fmt.Sprint(img) || note != "" {
		t.Fatalf("loaded %+v, %q", c, note)
	}
	for _, tc := range []struct{ body, want string }{
		{"not json", "the image config saved at /etc/aerolvm/image-config.json: invalid character"},
		{`{"Env":["NOEQUALS"]}`, "Env: entry 0 is not NAME=value"},
		{strings.Repeat(" ", maxConfig+1), "too big"},
	} {
		if err := os.WriteFile(filepath.Join(dir, "etc", "aerolvm", "image-config.json"), []byte(tc.body), 0o644); err != nil {
			t.Fatal(err)
		}
		if c, note := loadImageConfig(root); fmt.Sprint(c) != fmt.Sprint(imageConfig{}) || !strings.Contains(note, tc.want) {
			t.Errorf("loaded %+v, %q; want %q", c, note, tc.want)
		}
	}
	// A link the sandbox put there cannot send the read out of its root.
	outside := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(outside, []byte(`{"Cmd":["/outside"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, "etc", "aerolvm", "image-config.json"))
	if err := os.Symlink(outside, filepath.Join(dir, "etc", "aerolvm", "image-config.json")); err != nil {
		t.Fatal(err)
	}
	if c, note := loadImageConfig(root); len(c.Cmd) != 0 || note == "" {
		t.Errorf("read through a link out of the root: %+v, %q", c, note)
	}
}

// richImage is an image whose config names a program, with the fields the
// guest hands it.
func richImage(t *testing.T) *testImage {
	t.Helper()
	img := newImage(t, []entry{file("etc/os-release", "ID=test\n"),
		file("etc/passwd", "root:x:0:0:root:/root:/bin/sh\napp:x:1000:1000::/home/app:/bin/sh\n"),
		file("etc/group", "root:x:0:\napp:x:1000:\nwheel:x:27:other,app\n")})
	img.config = []byte(`{"os":"linux","config":{"Entrypoint":["/bin/server"],"Cmd":["--port","8080"],"Env":["PATH=/opt/bin:/bin","APP=1"],` +
		`"WorkingDir":"/srv","User":"app"}}`)
	var m imageManifest
	if err := json.Unmarshal(img.manifest, &m); err != nil {
		t.Fatal(err)
	}
	m.Config = descriptor{MediaType: mediaOCIConfig, Digest: digestOf(img.config), Size: int64(len(img.config))}
	img.setManifest(t, m)
	return img
}

// A whole boot runs what PCR16 measured: BOOT's command when it names
// one, else the image's own; with the image's Env, WorkingDir and User.
// A later start of the same disk (a cold start, whose drive holds only
// the agent) reads the same fields back.
func TestRunStartsTheMeasuredProgram(t *testing.T) {
	img := richImage(t)
	for _, tc := range []struct {
		name    string
		command []string
		argv    []string
	}{
		{"the image's own command", nil, []string{agentPath, "/bin/server", "--port", "8080"}},
		{"the create's command", []string{"/http-echo", "-listen=:8080"}, []string{agentPath, "/http-echo", "-listen=:8080"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := bootSystem(t)
			f.drives["vdb"] = img.drive(t)
			cfg := goodConfig()
			cfg["image"], cfg["agent"] = img.digest(), digestOf(img.agent)
			if tc.command != nil {
				cfg["command"] = tc.command
			}
			f.pidVal, f.dials, f.host = 1, []error{nil}, "BOOT "+bootArg(t, cfg)+"\nDISK\nDONE\n"
			if err := run(f, 1); err == nil || !strings.Contains(err.Error(), "fake exec returned") {
				t.Fatalf("run = %v", err)
			}
			if out := f.conns[0].out.String(); !strings.Contains(out, "MEASURED "+wantPCRs(cfg)+"\n") {
				t.Fatalf("guest wrote %q, want PCR16 with cmd=%s", out, commandText(tc.command))
			}
			wantEnv := []string{"HOME=/home/app", "TERM=linux", "PATH=/opt/bin:/bin", "SB_TOOLBOX_PROFILE=open", "APP=1",
				"SB_TOOLBOX_PORT=2280", "SB_TOOLBOX_TOKEN=t", "SB_TOOLBOX_MAIN_USER=1000:1000:27"}
			if !slices.Equal(f.execd, tc.argv) || !slices.Equal(f.execEnv, wantEnv) || f.execDir != "/srv" {
				t.Fatalf("exec argv %v env %v dir %q", f.execd, f.execEnv, f.execDir)
			}
			// The console names the measured cmd= and a count, never the
			// arguments (the host reads the console).
			if log := f.log.String(); !strings.Contains(log, fmt.Sprintf("program cmd=%s, %d arguments", commandText(tc.command), len(tc.argv)-1)) ||
				strings.Contains(log, "8080") {
				t.Errorf("console:\n%s", log)
			}
			// A cold start reads what the first boot saved.
			saved, err := os.ReadFile(filepath.Join(newRoot, "etc", "aerolvm", "image-config.json"))
			if err != nil || !bytes.Contains(saved, []byte(`"User":"app"`)) {
				t.Fatalf("saved config %s, %v", saved, err)
			}
			g := afterBoot(&fakeSystem{})
			a, err := os.CreateTemp(t.TempDir(), "agent")
			if err != nil {
				t.Fatal(err)
			}
			_ = start(g, a, parsedConfig(t, cfg), nil)
			if !slices.Equal(g.execd, tc.argv) || !slices.Equal(g.execEnv, wantEnv) || g.execDir != "/srv" {
				t.Fatalf("a later start: argv %v env %v dir %q", g.execd, g.execEnv, g.execDir)
			}
		})
	}
	// A User the image's files do not name: as Docker, the program does
	// not start (never as root in its place); the agent does, and the
	// console says why.
	t.Run("a User the image does not have", func(t *testing.T) {
		g := afterBoot(&fakeSystem{})
		old := newRoot
		newRoot = t.TempDir()
		t.Cleanup(func() { newRoot = old })
		root, err := os.OpenRoot(newRoot)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		if err := saveImageConfig(root, imageConfig{Cmd: []string{"/bin/server"}, User: "ghost"}); err != nil {
			t.Fatal(err)
		}
		a, err := os.CreateTemp(t.TempDir(), "agent")
		if err != nil {
			t.Fatal(err)
		}
		cfg := goodConfig()
		_ = start(g, a, parsedConfig(t, cfg), nil)
		if !slices.Equal(g.execd, []string{agentPath}) || slices.ContainsFunc(g.execEnv, func(kv string) bool { return strings.HasPrefix(kv, mainUserEnv) }) {
			t.Fatalf("argv %v env %v", g.execd, g.execEnv)
		}
		if log := g.log.String(); !strings.Contains(log, `the image's User: no user "ghost" in the image's /etc/passwd; the program does not start`) {
			t.Errorf("console:\n%s", log)
		}
	})
	// A later start whose saved fields are gone or garbled (the disk has
	// no integrity check): the program does not start, not even BOOT's
	// command, which would run as root, in /, without the image's Env. The
	// agent does, with its own settings, and the console says why.
	for _, tc := range []struct {
		name, saved, want string
		command           []string
	}{
		{"a garbled saved config", "\x8f\x13garbled", "the image config saved at /etc/aerolvm/image-config.json: invalid character", nil},
		{"a garbled saved config and a command", "\x8f\x13garbled", "the image config saved at /etc/aerolvm/image-config.json: invalid character", []string{"/bin/server"}},
		{"no saved config", "", "no image config saved at /etc/aerolvm/image-config.json", []string{"/bin/server"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := afterBoot(&fakeSystem{})
			old := newRoot
			newRoot = t.TempDir()
			t.Cleanup(func() { newRoot = old })
			if tc.saved != "" {
				if err := os.MkdirAll(filepath.Join(newRoot, "etc", "aerolvm"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(newRoot, "etc", "aerolvm", "image-config.json"), []byte(tc.saved), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			a, err := os.CreateTemp(t.TempDir(), "agent")
			if err != nil {
				t.Fatal(err)
			}
			cfg := goodConfig()
			if tc.command != nil {
				cfg["command"] = tc.command
			}
			_ = start(g, a, parsedConfig(t, cfg), nil)
			wantEnv := []string{"HOME=/", "TERM=linux", agentPATH, "SB_TOOLBOX_PROFILE=open", "SB_TOOLBOX_PORT=2280", "SB_TOOLBOX_TOKEN=t"}
			if !slices.Equal(g.execd, []string{agentPath}) || !slices.Equal(g.execEnv, wantEnv) || g.execDir != "" {
				t.Fatalf("argv %v env %v dir %q", g.execd, g.execEnv, g.execDir)
			}
			if log := g.log.String(); !strings.Contains(log, tc.want) || !strings.Contains(log, "; the program does not start") {
				t.Errorf("console:\n%s", log)
			}
		})
	}
	t.Run("BOOT refuses a command the guest could not run as measured", func(t *testing.T) {
		f := bootSystem(t)
		cfg := goodConfig()
		cfg["command"] = []string{"sh", "-c", "a\x00b"}
		f.pidVal, f.dials, f.host = 1, []error{nil}, "BOOT "+bootArg(t, cfg)+"\n"
		_ = run(f, 1)
		if out := f.conns[0].out.String(); !strings.Contains(out, "ERR boot config: container_command has a NUL byte, which no program argument can hold") {
			t.Fatalf("guest wrote %q", out)
		}
	})
}
