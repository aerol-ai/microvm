package nodeupgrade

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

const testAdminSocket = "/run/aerolvm-caddy/admin.sock"

// The files of a node install.sh moved onto Caddy's admin socket, as it
// writes them (scripts/install.sh write_environment, write_caddyfile).
func socketEnv(socket string) string {
	return "SB_PAT_TOKEN=kept-pat\nSB_CADDY_ADMIN_URL=unix://" + socket + "\nSB_CADDY_SERVER_ID=srv0\n"
}

func socketCaddyfile(socket string) string {
	return "{\n\tadmin unix/" + socket + "|0220\n\tauto_https disable_redirects\n}\n\n:80 {\n\trespond \"Sandbox not found\" 404\n}\n"
}

// onSocket makes r's node one install.sh moved onto the admin socket: its
// env file and Caddyfile name it, and the paths say so, as ResolvePaths
// reads them.
func onSocket(t *testing.T, r *rig, socket string) {
	t.Helper()
	r.paths.Caddyfile = filepath.Join(r.dir, "etc", "Caddyfile")
	r.paths.CaddyAdminSocket = socket
	r.u.Paths = r.paths
	if err := os.MkdirAll(filepath.Dir(r.paths.EnvFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.paths.EnvFile, []byte(socketEnv(socket)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.paths.Caddyfile, []byte(socketCaddyfile(socket)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// onTCP is what the move leaves: the same files with the TCP address.
func tcpEnv() string {
	return "SB_PAT_TOKEN=kept-pat\nSB_CADDY_ADMIN_URL=http://127.0.0.1:2019\nSB_CADDY_SERVER_ID=srv0\n"
}

func tcpCaddyfile() string {
	return "{\n\tadmin localhost:2019\n\tauto_https disable_redirects\n}\n\n:80 {\n\trespond \"Sandbox not found\" 404\n}\n"
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// A node install.sh moved onto the admin socket runs a sandboxd that
// reaches it. A rollback to a build that cannot (no FeatureCaddyAdminSocket
// in its `version -o json`, or no `sandboxd version` at all) would start
// one that reaches no Caddy and writes no route, so the rollback first
// points the Caddyfile and sandboxd.env at the TCP port and moves the
// running Caddy there, changing admin.listen alone, then starts it. A
// build that reaches the socket, a node on TCP, or an op that keeps
// sandboxd changes nothing. A failed move restarts Caddy onto the TCP
// Caddyfile; a stopped Caddy reads it when it starts. A rollback whose old
// build fails its health check stays on TCP: the build put back reaches it.
func TestRollbackMovesCaddyAdminBackToTCP(t *testing.T) {
	withSocket := func(v string) releaseFiles {
		rel := newRelease(v)
		rel.sandboxd = fakeBinary(v, true, "feature "+FeatureCaddyAdminSocket)
		return rel
	}
	for _, tc := range []struct {
		name        string
		old         releaseFiles // the build the rollback puts back
		node        func(*testing.T, *rig)
		caddyActive bool
		listenErr   error
		restartErr  error // Caddy's restart, after a failed move
		moves       bool
		restarts    bool // Caddy, onto the Caddyfile
		failed      bool // the rollback fails and the newer build comes back
	}{
		{name: "back to a build without the socket", old: newRelease("v0.6.11"), caddyActive: true, moves: true},
		{name: "back to a build from before sandboxd version", old: releaseFiles{version: "v0.6.11", sandboxd: fakeBinary("v0.6.11", false),
			toolboxd: []byte("toolboxd v0.6.11\n"), caddy: []byte("caddy for v0.6.11\n")}, caddyActive: true, moves: true},
		{name: "the move fails: Caddy restarts", old: newRelease("v0.6.11"), caddyActive: true, listenErr: errors.New("connection refused"), moves: true, restarts: true},
		// Caddy can neither move nor restart: the op reverts, and the newer
		// build it puts back reaches the TCP address the files now name.
		{name: "the move and the restart fail: the op reverts", old: newRelease("v0.6.11"), caddyActive: true, listenErr: errors.New("connection refused"),
			restartErr: errors.New("unit failed"), moves: true, restarts: true, failed: true},
		{name: "Caddy stopped", old: newRelease("v0.6.11"), moves: true},
		{name: "the old build fails its health check", old: releaseFiles{version: "v0.6.11", sandboxd: fakeBinary("v0.6.11", true, "BROKEN"),
			toolboxd: []byte("toolboxd v0.6.11\n"), caddy: []byte("caddy for v0.6.11\n")}, caddyActive: true, moves: true, failed: true},
		{name: "back to a build with the socket", old: withSocket("v0.6.11"), caddyActive: true},
		{name: "a node on TCP", old: newRelease("v0.6.11"), caddyActive: true, node: func(t *testing.T, r *rig) {
			r.paths.CaddyAdminSocket = ""
			r.u.Paths = r.paths
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := withSocket("v0.6.12")
			// The same Caddy: a rollback that puts back another one restarts it
			// anyway, and a restart here must be the failed move's.
			next.caddy = tc.old.caddy
			r := newRig(t, tc.old)
			onSocket(t, r, testAdminSocket)
			if tc.node != nil {
				tc.node(t, r)
			}
			if _, err := r.u.Run(context.Background(), r.from(next)); err != nil {
				t.Fatalf("upgrade: %v\n%s", err, r.out)
			}
			if got := readFile(t, r.paths.EnvFile); got != socketEnv(testAdminSocket) {
				t.Fatalf("the upgrade to a build that reaches the socket changed sandboxd.env:\n%s", got)
			}
			r.host.calls = nil
			r.host.active[caddyUnit] = tc.caddyActive
			var listened []string
			r.u.CaddyAdminListen = func(_ context.Context, socket, listen string) error {
				r.host.record("admin listen " + socket + " " + listen)
				listened = append(listened, socket+" "+listen)
				return tc.listenErr
			}
			if tc.restartErr != nil {
				r.host.fail["restart caddy"] = tc.restartErr
			}

			st, err := r.u.Run(context.Background(), Request{Version: "v0.6.11", Rollback: true, HealthTimeout: r.from(next).HealthTimeout})
			if tc.failed {
				if err == nil || st.Phase != PhaseFailed {
					t.Fatalf("rollback of a broken build = %+v, %v", st, err)
				}
				r.assertInstalled(next, next.caddy)
			} else if err != nil || st.Result != ResultUpgraded {
				t.Fatalf("rollback = %+v, %v\n%s", st, err, r.out)
			}

			env, cf := readFile(t, r.paths.EnvFile), readFile(t, r.paths.Caddyfile)
			if !tc.moves {
				if st.CaddyAdmin != "" || len(listened) != 0 || env != socketEnv(testAdminSocket) || cf != socketCaddyfile(testAdminSocket) {
					t.Fatalf("moved the admin API: state %q, listened %v\nenv:\n%s\nCaddyfile:\n%s", st.CaddyAdmin, listened, env, cf)
				}
				return
			}
			want := caddyAdminMoved
			if tc.restartErr != nil {
				want = caddyAdminMoving // the op settled failed; nothing runs it again
			}
			if st.CaddyAdmin != want {
				t.Fatalf("state CaddyAdmin = %q, want %q", st.CaddyAdmin, want)
			}
			if env != tcpEnv() || cf != tcpCaddyfile() {
				t.Fatalf("after the move\nenv:\n%s\nCaddyfile:\n%s", env, cf)
			}
			// sandboxd.env holds the PAT: still root's alone.
			if m := fileMode(t, r.paths.EnvFile); m != 0o600 {
				t.Fatalf("sandboxd.env mode %o, want 600", m)
			}
			if m := fileMode(t, r.paths.Caddyfile); m != 0o644 {
				t.Fatalf("Caddyfile mode %o, want 644", m)
			}
			if !tc.caddyActive {
				if len(listened) != 0 {
					t.Fatalf("moved a stopped Caddy: %v", listened)
				}
				r.never("restart caddy")
				return
			}
			if len(listened) != 1 || listened[0] != testAdminSocket+" localhost:2019" {
				t.Fatalf("admin listen calls = %v", listened)
			}
			// Before the build that reaches TCP only starts.
			if tc.restarts {
				r.order("admin listen", "restart caddy", "restart sandboxd")
			} else {
				r.order("admin listen", "restart sandboxd")
				r.never("restart caddy")
			}
		})
	}
}

// adminServer is a stand-in for Caddy's admin API on a unix socket: it
// records each request as "METHOD PATH CONTENT-TYPE BODY" and answers code.
type adminServer struct {
	socket string
	mu     sync.Mutex
	got    []string
}

func newAdminServer(t *testing.T, code int) *adminServer {
	t.Helper()
	// A socket path must fit in sun_path (104 bytes on macOS).
	dir, err := os.MkdirTemp("", "nuadm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	s := &adminServer{socket: filepath.Join(dir, "admin.sock")}
	ln, err := net.Listen("unix", s.socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		s.mu.Lock()
		s.got = append(s.got, req.Method+" "+req.URL.Path+" "+req.Header.Get("Content-Type")+" "+string(body))
		s.mu.Unlock()
		w.WriteHeader(code)
		_, _ = io.WriteString(w, "answer")
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return s
}

func (s *adminServer) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

// postCaddyAdminListen is one POST /config/admin/listen through the socket,
// the address as a JSON string; a refusal or no socket is an error.
func TestPostCaddyAdminListen(t *testing.T) {
	ok := newAdminServer(t, http.StatusOK)
	if err := postCaddyAdminListen(context.Background(), ok.socket, "localhost:2019"); err != nil {
		t.Fatal(err)
	}
	if got := ok.requests(); len(got) != 1 || got[0] != `POST /config/admin/listen application/json "localhost:2019"` {
		t.Fatalf("requests = %q", got)
	}
	bad := newAdminServer(t, http.StatusBadRequest)
	if err := postCaddyAdminListen(context.Background(), bad.socket, "localhost:2019"); err == nil || !strings.Contains(err.Error(), "400 Bad Request: answer") {
		t.Fatalf("a refused move = %v", err)
	}
	if err := postCaddyAdminListen(context.Background(), filepath.Join(t.TempDir(), "none.sock"), "localhost:2019"); err == nil {
		t.Fatal("no socket, no error")
	}
	var noContext context.Context
	if err := postCaddyAdminListen(noContext, ok.socket, "localhost:2019"); err == nil || len(ok.requests()) != 1 {
		t.Fatalf("a request that cannot be made = %v, requests %q", err, ok.requests())
	}
}

// An upgrader killed in the middle of the move leaves files that may name
// the socket while Caddy listens on it: boot recovery finishes the move
// (it is always safe, every build reaching TCP), with the real socket
// client, before it settles the op.
func TestRecoverFinishesTheCaddyAdminMove(t *testing.T) {
	caddy := newAdminServer(t, http.StatusOK)
	next := newRelease("v0.6.12")
	next.sandboxd = fakeBinary("v0.6.12", true, "feature "+FeatureCaddyAdminSocket)
	r := newRig(t, newRelease("v0.6.11"))
	onSocket(t, r, caddy.socket)
	if _, err := r.u.Run(context.Background(), r.from(next)); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, r.out)
	}
	crashAt(t, r, Request{Version: "v0.6.11", Rollback: true, HealthTimeout: r.from(next).HealthTimeout}, "caddy-admin-moving", "")
	if got := readFile(t, r.paths.EnvFile); got != socketEnv(caddy.socket) {
		t.Fatalf("the crash came after the files changed:\n%s", got)
	}

	res, err := Recover(context.Background(), r.paths, r.host, r.out)
	if err != nil || len(res) != 1 {
		t.Fatalf("recover = %+v, %v\n%s", res, err, r.out)
	}
	if env, cf := readFile(t, r.paths.EnvFile), readFile(t, r.paths.Caddyfile); env != tcpEnv() || cf != tcpCaddyfile() {
		t.Fatalf("after recovery\nenv:\n%s\nCaddyfile:\n%s", env, cf)
	}
	if got := caddy.requests(); len(got) != 1 || got[0] != `POST /config/admin/listen application/json "localhost:2019"` {
		t.Fatalf("Caddy was asked %q", got)
	}
	settled, err := LoadState(r.paths.StateDir, res[0].Op)
	if err != nil || settled.CaddyAdmin != caddyAdminMoved || !settled.terminal() {
		t.Fatalf("settled op = %+v, %v", settled, err)
	}

	// A move recovery cannot finish is reported with the op, which settles
	// as any interrupted op does: the sandboxd in place is the newer build,
	// which reaches the socket.
	if os.Geteuid() == 0 {
		return
	}
	r2 := newRig(t, newRelease("v0.6.11"))
	onSocket(t, r2, caddy.socket)
	if _, err := r2.u.Run(context.Background(), r2.from(next)); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, r2.out)
	}
	crashAt(t, r2, Request{Version: "v0.6.11", Rollback: true, HealthTimeout: r2.from(next).HealthTimeout}, "caddy-admin-moving", "")
	if err := os.Chmod(r2.paths.Caddyfile, 0); err != nil {
		t.Fatal(err)
	}
	res, err = Recover(context.Background(), r2.paths, r2.host, r2.out)
	_ = os.Chmod(r2.paths.Caddyfile, 0o644)
	if err != nil || len(res) != 1 || res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "point "+r2.paths.Caddyfile) {
		t.Fatalf("recover = %+v, %v\n%s", res, err, r2.out)
	}
	if got := readFile(t, r2.paths.EnvFile); got != socketEnv(caddy.socket) {
		t.Fatalf("env after a move that could not finish:\n%s", got)
	}
}

// ResolvePaths reads the admin socket from sandboxd's env files alone (what
// systemd hands sandboxd), never from this process's environment; a TCP
// address, a relative path or a node without Caddy is no socket.
func TestResolvePathsCaddyAdmin(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, "sandboxd.env")
	for _, tc := range []struct {
		name, file, process  string
		wantSocket, wantFile string
	}{
		{name: "socket", file: "SB_CADDY_ADMIN_URL=unix:///run/aerolvm-caddy/admin.sock\n", wantSocket: "/run/aerolvm-caddy/admin.sock", wantFile: defaultCaddyfile},
		{name: "quoted socket", file: "SB_CADDY_ADMIN_URL=\"unix:///run/aerolvm-caddy/admin.sock\"\n", wantSocket: "/run/aerolvm-caddy/admin.sock", wantFile: defaultCaddyfile},
		{name: "TCP", file: "SB_CADDY_ADMIN_URL=http://127.0.0.1:2019\n", wantFile: defaultCaddyfile},
		{name: "unset", file: "SB_API_PORT=21212\n", wantFile: defaultCaddyfile},
		{name: "relative path", file: "SB_CADDY_ADMIN_URL=unix://run/admin.sock\n", wantFile: defaultCaddyfile},
		{name: "only in this process's environment", file: "SB_API_PORT=21212\n", process: "unix:///run/aerolvm-caddy/admin.sock", wantFile: defaultCaddyfile},
		{name: "no Caddy", file: "SB_ENABLE_CADDY=false\nSB_CADDY_ADMIN_URL=unix:///run/aerolvm-caddy/admin.sock\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFile(t, env, []byte(tc.file))
			p, err := ResolvePaths(env, func(k string) string {
				if k == "SB_CADDY_ADMIN_URL" {
					return tc.process
				}
				return ""
			}, nil)
			if err != nil || p.CaddyAdminSocket != tc.wantSocket || p.Caddyfile != tc.wantFile {
				t.Fatalf("socket %q, Caddyfile %q (%v); want %q, %q", p.CaddyAdminSocket, p.Caddyfile, err, tc.wantSocket, tc.wantFile)
			}
		})
	}
}

// The edit keeps a file's mode, leaves a file it does not change (or one
// that is not there) alone, and rewrites every env file systemd hands
// sandboxd that names the socket.
func TestCaddyAdminFilesToTCP(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := rewriteFileKeepingAttrs(path, func(b []byte) []byte { return append(b, 'x') }); err != nil {
		t.Fatalf("a missing file: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a missing file was made")
	}
	if err := os.WriteFile(path, []byte("same\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	if err := rewriteFileKeepingAttrs(path, func(b []byte) []byte { return b }); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(path); !os.SameFile(before, after) {
		t.Fatal("a file the edit leaves as it was was written again")
	}
	if err := rewriteFileKeepingAttrs(path, func([]byte) []byte { return []byte("new\n") }); err != nil {
		t.Fatal(err)
	}
	if readFile(t, path) != "new\n" || fileMode(t, path) != 0o640 {
		t.Fatalf("rewritten: %q mode %o", readFile(t, path), fileMode(t, path))
	}
	// A folder no file can be made in: the edit fails, the file stays.
	if os.Geteuid() != 0 {
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		err := rewriteFileKeepingAttrs(path, func([]byte) []byte { return []byte("other\n") })
		_ = os.Chmod(dir, 0o700)
		if err == nil || readFile(t, path) != "new\n" {
			t.Fatalf("rewrite in a read-only folder = %v, file %q", err, readFile(t, path))
		}
	}
	// The file goes away while the edit runs: an error, and nothing is made.
	gone := filepath.Join(dir, "gone")
	writeFile(t, gone, []byte("a\n"))
	if err := rewriteFileKeepingAttrs(gone, func([]byte) []byte {
		_ = os.Remove(gone)
		return []byte("b\n")
	}); err == nil {
		t.Fatal("a file that went away was rewritten")
	}
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Fatal("a file that went away was made again")
	}
	// The rename fails (a folder took the name): an error, and the new copy
	// is not left beside it.
	taken := filepath.Join(dir, "taken")
	writeFile(t, taken, []byte("a\n"))
	orig := beforeCreate
	t.Cleanup(func() { beforeCreate = orig })
	beforeCreate = func(string) {
		_ = os.Remove(taken)
		if err := os.MkdirAll(filepath.Join(taken, "x"), 0o700); err != nil {
			t.Error(err)
		}
	}
	err := rewriteFileKeepingAttrs(taken, func([]byte) []byte { return []byte("b\n") })
	beforeCreate = orig
	if err == nil {
		t.Fatal("a rename onto a folder succeeded")
	}
	if _, err := os.Lstat(taken + ".aerolvm-new"); !os.IsNotExist(err) {
		t.Fatalf("the new copy was left behind: %v", err)
	}

	// Every env file that names the socket, quoted or not; other lines and
	// files stay as they are.
	r := newRig(t, newRelease("v0.6.11"))
	onSocket(t, r, testAdminSocket)
	cluster := clusterEnvFile(r.paths.EnvFile)
	local := filepath.Join(filepath.Dir(r.paths.EnvFile), "local.env")
	writeFile(t, cluster, []byte("SB_CLUSTER=1\nSB_CADDY_ADMIN_URL='unix://"+testAdminSocket+"'\n"))
	writeFile(t, local, []byte("SB_LOCAL=1\n"))
	if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r.host.active[caddyUnit] = false
	st := &State{Op: "op-files", Version: "v0.6.11", CaddyAdmin: caddyAdminToTCP}
	if err := r.u.moveCaddyAdminToTCP(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, cluster); got != "SB_CLUSTER=1\nSB_CADDY_ADMIN_URL=http://127.0.0.1:2019\n" {
		t.Fatalf("cluster.env:\n%s", got)
	}
	if got := readFile(t, local); got != "SB_LOCAL=1\n" {
		t.Fatalf("local.env:\n%s", got)
	}
	if readFile(t, r.paths.EnvFile) != tcpEnv() || readFile(t, r.paths.Caddyfile) != tcpCaddyfile() || st.CaddyAdmin != caddyAdminMoved {
		t.Fatalf("env:\n%s\nCaddyfile:\n%s\nstate %q", readFile(t, r.paths.EnvFile), readFile(t, r.paths.Caddyfile), st.CaddyAdmin)
	}
	// Again: nothing left to change, and the move still succeeds.
	if err := r.u.moveCaddyAdminToTCP(context.Background(), st); err != nil || st.CaddyAdmin != caddyAdminMoved {
		t.Fatalf("second move = %v, %q", err, st.CaddyAdmin)
	}

	// A file the move cannot write fails it before Caddy is touched.
	r2 := newRig(t, newRelease("v0.6.11"))
	onSocket(t, r2, testAdminSocket)
	if err := os.MkdirAll(r2.paths.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r2.u.Paths.Caddyfile = filepath.Join(r2.dir, "etc")
	listened := false
	r2.u.CaddyAdminListen = func(context.Context, string, string) error { listened = true; return nil }
	if err := r2.u.moveCaddyAdminToTCP(context.Background(), &State{Op: "op-dir", Version: "v0.6.11"}); err == nil || listened {
		t.Fatalf("a Caddyfile that is a folder: %v, Caddy moved %v", err, listened)
	}
	// So does a Caddy that cannot be restarted when it cannot be moved.
	r3 := newRig(t, newRelease("v0.6.11"))
	onSocket(t, r3, testAdminSocket)
	if err := os.MkdirAll(r3.paths.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r3.u.CaddyAdminListen = func(context.Context, string, string) error { return errors.New("refused") }
	r3.host.fail["restart caddy"] = errors.New("unit failed")
	if err := r3.u.moveCaddyAdminToTCP(context.Background(), &State{Op: "op-restart", Version: "v0.6.11"}); err == nil || !strings.Contains(err.Error(), "restart caddy onto localhost:2019") {
		t.Fatalf("a Caddy that can neither move nor restart: %v", err)
	}
	// A state that cannot be saved stops the move before any file changes:
	// recovery would not know to finish it.
	r4 := newRig(t, newRelease("v0.6.11"))
	onSocket(t, r4, testAdminSocket)
	envBefore, cfBefore := readFile(t, r4.paths.EnvFile), readFile(t, r4.paths.Caddyfile)
	if err := r4.u.moveCaddyAdminToTCP(context.Background(), &State{Op: "op-nosave", Version: "v0.6.11"}); err == nil ||
		readFile(t, r4.paths.EnvFile) != envBefore || readFile(t, r4.paths.Caddyfile) != cfBefore {
		t.Fatalf("a move with no state folder = %v\nenv:\n%s", err, readFile(t, r4.paths.EnvFile))
	}
	// An env file the move cannot read fails it, naming the file, before
	// Caddy is touched.
	r5 := newRig(t, newRelease("v0.6.11"))
	onSocket(t, r5, testAdminSocket)
	if err := os.MkdirAll(r5.paths.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(clusterEnvFile(r5.paths.EnvFile), 0o700); err != nil {
		t.Fatal(err)
	}
	listened = false
	r5.u.CaddyAdminListen = func(context.Context, string, string) error { listened = true; return nil }
	if err := r5.u.moveCaddyAdminToTCP(context.Background(), &State{Op: "op-env", Version: "v0.6.11"}); err == nil ||
		!strings.Contains(err.Error(), clusterEnvFile(r5.paths.EnvFile)) || listened {
		t.Fatalf("an env file that is a folder: %v, Caddy moved %v", err, listened)
	}
}

// The TCP address the upgrader moves to is install.sh's, and its patterns
// match the lines install.sh writes for the socket.
func TestCaddyAdminMatchesInstallSh(t *testing.T) {
	raw, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, want := range []string{
		"\nCADDY_ADMIN_TCP=\"" + caddyAdminTCPListen + "\"\n",
		"\nCADDY_ADMIN_TCP_URL=\"" + caddyAdminTCPURL + "\"\n",
		"\nCADDY_ADMIN_SOCKET_URL=\"unix://$CADDY_ADMIN_SOCKET\"\n",
		"\nCADDY_ADMIN_SOCKET_LISTEN=\"unix/$CADDY_ADMIN_SOCKET|0220\"\n",
		"\nSB_CADDY_ADMIN_URL=$CADDY_ADMIN_URL\n",
		"\n\tadmin $CADDY_ADMIN_LISTEN\n",
		"\n\tadmin $CADDY_ADMIN_LISTEN${email_line}\n",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("install.sh has no %q", strings.TrimSpace(want))
		}
	}
	sock := regexp.MustCompile(`\nCADDY_ADMIN_SOCKET_DIR="([^"]+)"\nCADDY_ADMIN_SOCKET="\$CADDY_ADMIN_SOCKET_DIR/([^"]+)"\n`).FindStringSubmatch(src)
	if sock == nil {
		t.Fatal("install.sh names no admin socket")
	}
	socket := sock[1] + "/" + sock[2]
	if !envAdminSocketRe.MatchString("SB_CADDY_ADMIN_URL=unix://"+socket) || adminSocketOf("unix://"+socket) != socket {
		t.Error("the env pattern misses install.sh's socket URL")
	}
	if got := caddyfileAdminSocketRe.ReplaceAllString("{\n\tadmin unix/"+socket+"|0220\n}\n", "${1}admin X"); got != "{\n\tadmin X\n}\n" {
		t.Errorf("the Caddyfile pattern on install.sh's line: %q", got)
	}
	var info buildInfo
	if err := json.Unmarshal([]byte(`{"version":"v1","features":["`+FeatureCaddyAdminSocket+`"]}`), &info); err != nil || len(info.Features) != 1 {
		t.Fatalf("features not read: %+v %v", info, err)
	}
}
