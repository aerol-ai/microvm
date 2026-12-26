package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// fakeJailerUserFiles points the start check at a host where uid 1000 is a
// cloud image's login user (sudo, bash), as on a Terraform node an older
// bootstrap set up, with or without a sandboxd-jailer user (996), and
// returns the two files.
func fakeJailerUserFiles(t *testing.T, withJailer bool) (string, string) {
	t.Helper()
	dir := t.TempDir()
	users, groups := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	u := "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
	g := "root:x:0:\nsudo:x:27:ubuntu\nubuntu:x:1000:\n"
	if withJailer {
		u += "sandboxd-jailer:x:996:996::/home/sandboxd-jailer:/usr/sbin/nologin\n"
		g += "sandboxd-jailer:x:996:\n"
	}
	if err := os.WriteFile(users, []byte(u), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(groups, []byte(g), 0o644); err != nil {
		t.Fatal(err)
	}
	old := jailerUserFiles
	jailerUserFiles.users, jailerUserFiles.groups = users, groups
	t.Cleanup(func() { jailerUserFiles = old })
	return users, groups
}

// fakeAgentUID makes sandboxd's own uid uid for the test.
func fakeAgentUID(t *testing.T, uid int) {
	t.Helper()
	old := agentUID
	agentUID = func() int { return uid }
	t.Cleanup(func() { agentUID = old })
}

// fakeUseradd points useraddBinary at a script that records its arguments
// in a file and appends sandboxd-jailer (uid and gid 995) to the user and
// group files, as useradd --user-group does. It returns the arguments file.
func fakeUseradd(t *testing.T, users, groups string) string {
	t.Helper()
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := filepath.Join(dir, "useradd")
	body := "#!/bin/sh\necho \"$@\" >> '" + argsFile + "'\n" +
		"echo 'sandboxd-jailer:x:995:995::/nonexistent:/usr/sbin/nologin' >> '" + users + "'\n" +
		"echo 'sandboxd-jailer:x:995:' >> '" + groups + "'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	old := useraddBinary
	useraddBinary = script
	t.Cleanup(func() { useraddBinary = old })
	return argsFile
}

func TestEnsureFirecrackerJailerUser(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cfg        config.Config
		split      bool
		agent      int
		withJailer bool
		wantIDs    [2]int // the ids cfg holds after
		wantErr    string
		wantLog    string
	}{
		{name: "the jailer as sandboxd-jailer: untouched", cfg: config.Config{UseJailer: true, JailerUID: 996, JailerGID: 996},
			withJailer: true, wantIDs: [2]int{996, 996}},
		{name: "no jailer: no user to check", cfg: config.Config{UseJailer: false, JailerUID: 1000, JailerGID: 1000},
			wantIDs: [2]int{1000, 1000}},
		{name: "single, the old 1000 login user: switched to the sandboxd-jailer already there",
			cfg: config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, withJailer: true, wantIDs: [2]int{996, 996},
			wantLog: "configured_uid=1000 configured_gid=1000 uid=996 gid=996 made_user=false"},
		// The root helper always runs the jailer, whatever sandboxd's
		// setting, and sandboxd cannot make a user: a refusal, as before.
		{name: "split, the login user: refused", cfg: config.Config{UseJailer: false, JailerUID: 1000, JailerGID: 1000},
			split: true, agent: 997, withJailer: true, wantIDs: [2]int{1000, 1000}, wantErr: "the user ubuntu, in the sudo group"},
		{name: "split as sandboxd-jailer", cfg: config.Config{JailerUID: 996, JailerGID: 996}, split: true, agent: 997,
			withJailer: true, wantIDs: [2]int{996, 996}},
		// The jailer's user shares no uid or gid with the V8 jail's (#2357).
		// config.Load compared the ids as set; single mode may pick
		// sandboxd-jailer after it, so the pick is compared here, before the
		// line that says VMs run as it.
		{name: "single, the pick is the V8 jail's uid: refused, ids kept",
			cfg:        mergeJail(config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, true, 996, 61001),
			withJailer: true, wantIDs: [2]int{1000, 1000},
			wantErr: "SB_ISOLATE_JAIL_UID=996 is the Firecracker jailer's uid (sandboxd-jailer, which sandboxd runs every VM as in place of SB_JAILER_UID/SB_JAILER_GID): " +
				"an escape from a V8 sandbox or from them could signal the other's processes and read their files; leave SB_ISOLATE_JAIL_UID unset for its default 61001, or give the sandboxd-jailer user another uid (usermod -u)"},
		{name: "single, the pick is the V8 jail's gid: refused, ids kept",
			cfg:        mergeJail(config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, true, 61001, 996),
			withJailer: true, wantIDs: [2]int{1000, 1000},
			wantErr: "SB_ISOLATE_JAIL_GID=996 is the Firecracker jailer's gid (sandboxd-jailer, which"},
		{name: "single, the pick is the V8 jail's gid: the step moves the jail or the pick's group",
			cfg:        mergeJail(config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, true, 61001, 996),
			withJailer: true, wantIDs: [2]int{1000, 1000},
			wantErr: "leave SB_ISOLATE_JAIL_GID unset for its default 61001, or give the sandboxd-jailer group another gid (groupmod -g)"},
		{name: "single, the pick shares nothing with the V8 jail: switched",
			cfg:        mergeJail(config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, true, 61001, 61001),
			withJailer: true, wantIDs: [2]int{996, 996}, wantLog: "uid=996 gid=996 made_user=false"},
		{name: "single, the pick is the jail's uid, V8 jail off: switched",
			cfg:        mergeJail(config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, false, 996, 996),
			withJailer: true, wantIDs: [2]int{996, 996}, wantLog: "uid=996 gid=996 made_user=false"},
		{name: "single, the pick is the jail's uid, V8 off: switched",
			cfg:        config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000, IsolateUseJail: true, IsolateJailUID: 996, IsolateJailGID: 996},
			withJailer: true, wantIDs: [2]int{996, 996}, wantLog: "uid=996 gid=996 made_user=false"},
		{name: "single, the user as set is the V8 jail's gid: refused",
			cfg:        mergeJail(config.Config{UseJailer: true, JailerUID: 996, JailerGID: 996}, true, 61001, 996),
			withJailer: true, wantIDs: [2]int{996, 996}, wantErr: "SB_ISOLATE_JAIL_GID=996 is the Firecracker jailer's gid (SB_JAILER_UID/SB_JAILER_GID)"},
		// Split jails every V8 group, whatever sandboxd's own setting.
		{name: "split, the V8 jail's gid: refused",
			cfg:   mergeJail(config.Config{JailerUID: 996, JailerGID: 996}, false, 61001, 996),
			split: true, agent: 997, withJailer: true, wantIDs: [2]int{996, 996},
			wantErr: "SB_ISOLATE_JAIL_GID=996 is the Firecracker jailer's gid (SB_JAILER_UID/SB_JAILER_GID)"},
		{name: "split, the V8 jail's uid: refused",
			cfg:   mergeJail(config.Config{JailerUID: 996, JailerGID: 996}, false, 996, 61001),
			split: true, agent: 997, withJailer: true, wantIDs: [2]int{996, 996},
			wantErr: "SB_ISOLATE_JAIL_UID=996 is the Firecracker jailer's uid"},
		// Nor with the WASM workers' (#2364): a worker in the jailer's
		// group could read every VM's files.
		{name: "single, the pick is the WASM workers' gid: refused, ids kept",
			cfg:        mergeWasm(config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, true, 61000, 996),
			withJailer: true, wantIDs: [2]int{1000, 1000},
			wantErr: "SB_WASM_WORKER_GID=996 is the Firecracker jailer's gid (sandboxd-jailer, which sandboxd runs every VM as in place of SB_JAILER_UID/SB_JAILER_GID): " +
				"an escape from a WASM sandbox or from them could reach what the other shares with its group, such as every VM's files; leave SB_WASM_WORKER_GID unset for its default 61000, or give the sandboxd-jailer group another gid (groupmod -g)"},
		{name: "single, the pick is the WASM workers' uid: refused, ids kept",
			cfg:        mergeWasm(config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, true, 996, 61000),
			withJailer: true, wantIDs: [2]int{1000, 1000},
			wantErr: "SB_WASM_WORKER_UID=996 is the Firecracker jailer's uid (sandboxd-jailer, which"},
		{name: "single, the pick shares nothing with the WASM workers: switched",
			cfg:        mergeWasm(config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, true, 61000, 61000),
			withJailer: true, wantIDs: [2]int{996, 996}, wantLog: "uid=996 gid=996 made_user=false"},
		{name: "single, the pick is the WASM workers' gid, workers do not drop: switched",
			cfg:        mergeWasm(config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, false, 61000, 996),
			withJailer: true, wantIDs: [2]int{996, 996}, wantLog: "uid=996 gid=996 made_user=false"},
		{name: "single, the pick is the WASM workers' gid, WASM off: switched",
			cfg:        config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000, WasmWorkerDropPrivs: true, WasmWorkerUID: 61000, WasmWorkerGID: 996},
			withJailer: true, wantIDs: [2]int{996, 996}, wantLog: "uid=996 gid=996 made_user=false"},
		{name: "single, the user as set is the WASM workers' gid: refused",
			cfg:        mergeWasm(config.Config{UseJailer: true, JailerUID: 996, JailerGID: 996}, true, 61000, 996),
			withJailer: true, wantIDs: [2]int{996, 996}, wantErr: "SB_WASM_WORKER_GID=996 is the Firecracker jailer's gid (SB_JAILER_UID/SB_JAILER_GID)"},
		// Split's root helper drops every worker, whatever sandboxd's
		// own setting.
		{name: "split, the WASM workers' gid: refused",
			cfg:   mergeWasm(config.Config{JailerUID: 996, JailerGID: 996}, false, 61000, 996),
			split: true, agent: 997, withJailer: true, wantIDs: [2]int{996, 996},
			wantErr: "SB_WASM_WORKER_GID=996 is the Firecracker jailer's gid (SB_JAILER_UID/SB_JAILER_GID)"},
		{name: "split, the WASM workers apart",
			cfg:   mergeWasm(config.Config{JailerUID: 996, JailerGID: 996}, false, 61000, 61000),
			split: true, agent: 997, withJailer: true, wantIDs: [2]int{996, 996}},
		// The V8 jail is named first when both share the pick's gid.
		{name: "single, the pick is the V8 jail's and the WASM workers' gid: the jail named",
			cfg:        mergeWasm(mergeJail(config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}, true, 61001, 996), true, 61000, 996),
			withJailer: true, wantIDs: [2]int{1000, 1000},
			wantErr: "SB_ISOLATE_JAIL_GID=996 is the Firecracker jailer's gid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeJailerUserFiles(t, tc.withJailer)
			fakeAgentUID(t, tc.agent)
			var logs bytes.Buffer
			cfg := tc.cfg
			err := ensureFirecrackerJailerUser(context.Background(), &cfg, tc.split, slog.New(slog.NewTextHandler(&logs, nil)))
			if tc.wantErr == "" && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("error %v, want it to say %q", err, tc.wantErr)
			}
			if got := [2]int{cfg.JailerUID, cfg.JailerGID}; got != tc.wantIDs {
				t.Fatalf("jailer ids %v, want %v", got, tc.wantIDs)
			}
			if tc.wantLog == "" && logs.Len() != 0 {
				t.Fatalf("logged %s", logs.String())
			}
			if tc.wantLog != "" && (!strings.Contains(logs.String(), tc.wantLog) || strings.Count(logs.String(), "\n") != 1) {
				t.Fatalf("log %q, want one line saying %q", logs.String(), tc.wantLog)
			}
		})
	}
}

// mergeJail turns on V8 isolates in c, jailed or not, with the jail's ids.
func mergeJail(c config.Config, jail bool, uid, gid int) config.Config {
	c.EnableIsolate, c.IsolateUseJail, c.IsolateJailUID, c.IsolateJailGID = true, jail, uid, gid
	return c
}

// mergeWasm turns on WASM in c, its workers dropping to their ids or not.
func mergeWasm(c config.Config, drop bool, uid, gid int) config.Config {
	c.EnableWasm, c.WasmWorkerDropPrivs, c.WasmWorkerUID, c.WasmWorkerGID = true, drop, uid, gid
	return c
}

// On a node with no sandboxd-jailer, sandboxd runs install.sh's useradd and
// uses the new user; when its group is there already, useradd puts the
// user in it rather than make another.
func TestEnsureFirecrackerJailerUserMakesTheUser(t *testing.T) {
	for _, tc := range []struct {
		name, extraGroup, wantArgs string
	}{
		{name: "new group", wantArgs: "--system --no-create-home --shell /usr/sbin/nologin --user-group sandboxd-jailer"},
		{name: "existing group", extraGroup: "sandboxd-jailer:x:995:\n", wantArgs: "--system --no-create-home --shell /usr/sbin/nologin --gid sandboxd-jailer sandboxd-jailer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			users, groups := fakeJailerUserFiles(t, false)
			if tc.extraGroup != "" {
				f, err := os.OpenFile(groups, os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = f.WriteString(tc.extraGroup)
				f.Close()
			}
			fakeAgentUID(t, 0)
			argsFile := fakeUseradd(t, users, groups)
			var logs bytes.Buffer
			cfg := config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}
			if err := ensureFirecrackerJailerUser(context.Background(), &cfg, false, slog.New(slog.NewTextHandler(&logs, nil))); err != nil {
				t.Fatal(err)
			}
			args, err := os.ReadFile(argsFile)
			if err != nil || strings.TrimSpace(string(args)) != tc.wantArgs {
				t.Fatalf("useradd ran with %q (%v), want %q", args, err, tc.wantArgs)
			}
			if cfg.JailerUID != 995 || cfg.JailerGID != 995 {
				t.Fatalf("jailer ids %d:%d, want the new user's 995:995", cfg.JailerUID, cfg.JailerGID)
			}
			for _, w := range []string{"level=WARN", "made_user=true", "uid 1000 is the user ubuntu"} {
				if !strings.Contains(logs.String(), w) {
					t.Errorf("log %q does not say %q", logs.String(), w)
				}
			}
		})
	}
}

// A useradd that fails leaves sandboxd stopped with its output, the reason
// and the fix, and the configured ids untouched.
func TestEnsureFirecrackerJailerUserUseraddFails(t *testing.T) {
	fakeJailerUserFiles(t, false)
	fakeAgentUID(t, 0)
	dir := t.TempDir()
	script := filepath.Join(dir, "useradd")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 'useradd: cannot lock /etc/passwd; try again later.' >&2\nexit 10\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := useraddBinary
	useraddBinary = script
	t.Cleanup(func() { useraddBinary = old })
	cfg := config.Config{UseJailer: true, JailerUID: 1000, JailerGID: 1000}
	err := ensureFirecrackerJailerUser(context.Background(), &cfg, false, testLogger())
	for _, w := range []string{"SB_JAILER_UID=1000", "cannot lock /etc/passwd", "exit status 10", "useradd --system"} {
		if err == nil || !strings.Contains(err.Error(), w) {
			t.Errorf("error %v does not say %q", err, w)
		}
	}
	if cfg.JailerUID != 1000 || cfg.JailerGID != 1000 {
		t.Fatalf("ids changed to %d:%d on a refusal", cfg.JailerUID, cfg.JailerGID)
	}
}

// runFirecrackerEnv is the env for a Run that reaches the Firecracker block
// with the jailer as uid 1000 and then fails at the TAP pool seed.
func runFirecrackerEnv(t *testing.T) {
	t.Helper()
	paths := setBaseRunEnv(t)
	t.Setenv("SB_ENABLE_FIRECRACKER", "true")
	t.Setenv("SB_FIRECRACKER_BINARY", "/bin/true")
	t.Setenv("SB_JAILER_BINARY", "/bin/true")
	t.Setenv("SB_FIRECRACKER_KERNEL", paths.firecrackerKernel)
	t.Setenv("SB_FIRECRACKER_RUN_DIR", paths.firecrackerRunDir)
	t.Setenv("SB_FIRECRACKER_USE_JAILER", "true")
	t.Setenv("SB_JAILER_CHROOT_BASE", filepath.Join(paths.rootDir, "jailer"))
	t.Setenv("SB_JAILER_UID", "1000")
	t.Setenv("SB_JAILER_GID", "1000")
	// Bad enough to fail the next step, so Run stops right after the
	// jailer's user is settled.
	t.Setenv("SB_FIRECRACKER_TAP_BASE_CIDR", "172.19.0.0/30")
	t.Setenv("SB_FIRECRACKER_TAP_POOL_SIZE", "999999")
	t.Setenv("SB_FIRECRACKER_SKOPEO_BIN", "/bin/true")
	t.Setenv("SB_FIRECRACKER_UMOCI_BIN", "/bin/true")
	t.Setenv("SB_FIRECRACKER_MKFS_BIN", "/bin/true")
}

// An upgraded single node whose cluster.env still says 1000 (the image's
// login user) goes on to start Firecracker as sandboxd-jailer instead of
// exiting: Run gets past the jailer's user to the TAP pool.
func TestRun_FirecrackerSwitchesAJailerLoginUser(t *testing.T) {
	runFirecrackerEnv(t)
	users, groups := fakeJailerUserFiles(t, false)
	fakeAgentUID(t, 0)
	fakeUseradd(t, users, groups)
	var logs bytes.Buffer
	err := Run(context.Background(), slog.New(slog.NewTextHandler(&logs, nil)), nil)
	if err == nil || !strings.Contains(err.Error(), "tap pool seed") {
		t.Fatalf("Run error %v, want it to reach the TAP pool seed", err)
	}
	if !strings.Contains(logs.String(), "new VMs run as the system user sandboxd-jailer") || !strings.Contains(logs.String(), "uid=995 gid=995 made_user=true") {
		t.Fatalf("Run did not say it switched the jailer's user: %s", logs.String())
	}
}

// Where sandboxd cannot switch (here: it is not root), Run stops before any
// Firecracker work and says which setting to change and how.
func TestRun_FirecrackerRefusesAJailerLoginUser(t *testing.T) {
	runFirecrackerEnv(t)
	fakeJailerUserFiles(t, false)
	fakeAgentUID(t, 997)

	err := Run(context.Background(), testLogger(), nil)
	if err == nil {
		t.Fatal("Run started Firecracker with the jailer as a login user")
	}
	for _, w := range []string{"SB_JAILER_UID=1000", "the user ubuntu, in the sudo group", "useradd --system"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("Run error %q\ndoes not say %q", err, w)
		}
	}
	if strings.Contains(err.Error(), "tap pool seed") {
		t.Error("Run went on to the TAP pool after refusing the jailer's user")
	}
}
