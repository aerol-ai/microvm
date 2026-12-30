package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/ringwire"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// sealedMarker is in every plaintext a sealed node holds: no output of
// sealed-check may carry it.
const sealedMarker = "PLAINTEXT-MARKER"

// sealedNode is a node with custody=file: an env file, a key file, and a
// database holding every kind of sealed value for two sandboxes, plus a
// cluster secret the server key wraps and one a Vault key store wraps.
type sealedNode struct {
	dir, env, db, keyFile string
	key                   []byte
}

func newSealedNode(t *testing.T, extraEnv ...string) sealedNode {
	t.Helper()
	dir := t.TempDir()
	n := sealedNode{dir: dir, env: filepath.Join(dir, "sandboxd.env"), db: filepath.Join(dir, "db", "state.db"),
		keyFile: filepath.Join(dir, "credential_encryption.key")}
	lines := append([]string{"SB_DB_PATH=" + n.db, "SB_CREDENTIAL_ENCRYPTION_KEY_PATH=" + n.keyFile,
		"SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH=" + n.keyFile + ".wrapped"}, extraEnv...)
	if err := os.WriteFile(n.env, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The command sets these from the env file; t.Setenv restores them.
	for _, k := range []string{"SB_DB_PATH", "SB_CREDENTIAL_ENCRYPTION_KEY_PATH", "SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH",
		"SB_CREDENTIAL_KEY_RING_PATH", "SB_CREDENTIAL_KEY_CUSTODY", "SB_CREDENTIAL_ENCRYPTION_KEY", "SB_SECRET_PROVIDER",
		"SB_SECRET_AWS_KMS_KEY_ID", "SB_PAT_TOKEN", "SB_ENABLE_CLUSTER"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	var err error
	if n.key, err = secrets.NewServerKey(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(n.keyFile, []byte(base64.StdEncoding.EncodeToString(n.key)), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := secrets.NewCipherFromKey(n.key)
	if err != nil {
		t.Fatal(err)
	}
	n.fill(t, c, "sb-a", "sb-b")
	return n
}

// fill seals one of each value for every sandbox in ids with c.
func (n sealedNode) fill(t *testing.T, c *secrets.Cipher, ids ...string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenWithSecretCipher(n.db, c)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	for _, id := range ids {
		sb := &models.Sandbox{ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStarted, CPU: 1, MemoryMB: 512, DiskGB: 5,
			OSUser: "root", CreatedAt: now, UpdatedAt: now, LastActiveAt: now, AuditIncarnationID: "inc-" + id,
			ToolboxEnabled: true, ToolboxToken: sealedMarker + "-token-" + id}
		sb.RegistryAuthSealed, _ = c.Encrypt([]byte(`{"password":"` + sealedMarker + `"}`))
		if err := st.Create(ctx, sb); err != nil {
			t.Fatal(err)
		}
		env, _ := c.EncryptWithAAD([]byte(`{"K":"`+sealedMarker+`"}`), secrets.EnvAAD(id, sb.AuditIncarnationID))
		if err := st.PutEnv(ctx, id, env); err != nil {
			t.Fatal(err)
		}
		mounts, _ := c.Encrypt([]byte(`{"secret":"` + sealedMarker + `"}`))
		if err := st.PutMounts(ctx, id, mounts); err != nil {
			t.Fatal(err)
		}
	}
	if ids[0] != "sb-a" {
		return
	}
	put := func(id string, sealed []byte, b secrets.SealBinding) {
		if _, err := st.PutClusterSecret(ctx, store.ClusterSecretRecord{Ref: b.Ref, SandboxID: id, Version: 1, Recipients: []string{"n1"},
			SealedPayload: sealed, SealGeneration: 1}); err != nil {
			t.Fatal(err)
		}
	}
	plain := []byte(`{"env":{"K":"` + sealedMarker + `"}}`)
	local := secrets.SealBinding{SandboxID: "sb-a", IncarnationID: "inc-sb-a", Ref: secrets.FormatRef("sb-a", "inc-sb-a", 1), Version: 1, Generation: 1}
	sealed, err := secrets.SealRawEnvelopeBound(c, plain, []string{"n1"}, local)
	if err != nil {
		t.Fatal(err)
	}
	put("sb-a", sealed, local)
	vault := secrets.SealBinding{SandboxID: "sb-b", IncarnationID: "inc-sb-b", Ref: secrets.FormatRef("sb-b", "inc-sb-b", 1), Version: 1, Generation: 1}
	sealed, err = secrets.SealRawEnvelopeWrappedBound(plain, []string{"n1"}, vault, func(dek []byte) ([]byte, error) {
		return []byte(ringwire.TagVault + "v1:not-the-server-key"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	put("sb-b", sealed, vault)
}

func (n sealedNode) check(t *testing.T, args ...string) (code int, stdout, stderr, report string) {
	t.Helper()
	rep := filepath.Join(t.TempDir(), "termination-log")
	var out, errb bytes.Buffer
	code = runSealedCheckCLI(append([]string{"--env-file", n.env, "--report-file", rep}, args...), &out, &errb)
	raw, err := os.ReadFile(rep)
	if err != nil {
		t.Fatalf("no report: %v\n%s", err, errb.String())
	}
	// Nothing the node keeps secret, and nothing that names it, reaches
	// any output.
	for _, s := range []string{out.String(), errb.String(), string(raw)} {
		for _, bad := range []string{sealedMarker, "sb-a", "sb-b", "inc-", base64.StdEncoding.EncodeToString(n.key), "key_id", "keyid"} {
			if strings.Contains(s, bad) {
				t.Fatalf("output carries %q:\n%s", bad, s)
			}
		}
	}
	return code, out.String(), errb.String(), string(raw)
}

const sealedAllOpen = `custody=file
result=ok
sealed.cluster_secrets.failed=0
sealed.cluster_secrets.not_checked=1
sealed.cluster_secrets.opened=1
sealed.env.failed=0
sealed.env.opened=2
sealed.mounts.failed=0
sealed.mounts.opened=2
sealed.registry_auth.failed=0
sealed.registry_auth.opened=2
sealed.toolbox_token.failed=0
sealed.toolbox_token.opened=2
`

// The restored key opens every sealed value; the report is stdout byte
// for byte; the database is not changed.
func TestSealedCheckOpensEverything(t *testing.T) {
	n := newSealedNode(t)
	before, err := os.ReadFile(n.db)
	if err != nil {
		t.Fatal(err)
	}
	code, out, stderr, report := n.check(t)
	if code != 0 || out != sealedAllOpen {
		t.Fatalf("exit %d:\n%s\n%s", code, out, stderr)
	}
	if report != out {
		t.Fatalf("report %q, stdout %q", report, out)
	}
	if after, _ := os.ReadFile(n.db); !bytes.Equal(before, after) {
		t.Fatal("sealed-check changed the database")
	}
	// The flags name the files as the env file does.
	t.Setenv("SB_DB_PATH", "/nonexistent/state.db")
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY_PATH", "/nonexistent/key")
	code, out, _, _ = n.check(t, "--state-db", n.db, "--key-file", n.keyFile)
	if code != 0 || out != sealedAllOpen {
		t.Fatalf("with flags: exit %d:\n%s", code, out)
	}
}

// A key from the environment is read before the key file, as sandboxd
// reads it.
func TestSealedCheckTakesTheEnvironmentsKey(t *testing.T) {
	n := newSealedNode(t)
	if err := os.WriteFile(n.keyFile, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(n.key))
	if code, out, stderr, _ := n.check(t); code != 0 || out != sealedAllOpen {
		t.Fatalf("exit %d:\n%s\n%s", code, out, stderr)
	}
}

// Another key opens nothing: every value fails, the run exits 1, and the
// report still says so.
func TestSealedCheckWrongKey(t *testing.T) {
	n := newSealedNode(t)
	other, _ := secrets.NewServerKey()
	if err := os.WriteFile(n.keyFile, []byte(base64.StdEncoding.EncodeToString(other)), 0o600); err != nil {
		t.Fatal(err)
	}
	want := `custody=file
result=failed
sealed.cluster_secrets.failed=1
sealed.cluster_secrets.not_checked=1
sealed.cluster_secrets.opened=0
sealed.env.failed=2
sealed.env.opened=0
sealed.mounts.failed=2
sealed.mounts.opened=0
sealed.registry_auth.failed=2
sealed.registry_auth.opened=0
sealed.toolbox_token.failed=2
sealed.toolbox_token.opened=0
`
	code, out, _, report := n.check(t)
	if code != 1 || out != want || report != out {
		t.Fatalf("exit %d:\n%s\nreport:\n%s", code, out, report)
	}

	// On a cell with AWS KMS an untagged copy the server key does not
	// open may be a KMS row: not checked, not failed.
	n = newSealedNode(t, "SB_SECRET_PROVIDER=awskms", "SB_SECRET_AWS_KMS_KEY_ID=alias/aerolvm")
	if err := os.WriteFile(n.keyFile, []byte(base64.StdEncoding.EncodeToString(other)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _, _ = n.check(t)
	if code != 1 || !strings.Contains(out, "sealed.cluster_secrets.failed=0\nsealed.cluster_secrets.not_checked=2\n") || !strings.Contains(out, "sealed.env.failed=2\n") {
		t.Fatalf("a KMS cell: exit %d:\n%s", code, out)
	}
}

// After a rotation the ring opens values under its old key and its new
// one, as sandboxd does.
func TestSealedCheckReadsTheRing(t *testing.T) {
	n := newSealedNode(t)
	for _, step := range []string{"--stage", "--promote"} {
		if out, err := runKey(t, "rotate", step, "--env-file", n.env); err != nil {
			t.Fatalf("rotate %s: %v\n%s", step, err, out)
		}
	}
	cfg, err := config.LoadForKeyTool()
	if err != nil {
		t.Fatal(err)
	}
	c, _, _, err := sealedCheckCipher(cfg)
	if err != nil || c == nil || c.CurrentKeyID() != 1 {
		t.Fatalf("the ring: %v", err)
	}
	n.fill(t, c, "sb-c")
	code, out, stderr, _ := n.check(t)
	if code != 0 || !strings.Contains(out, "sealed.env.failed=0\nsealed.env.opened=3\n") || !strings.Contains(out, "sealed.toolbox_token.opened=3\n") {
		t.Fatalf("exit %d:\n%s\n%s", code, out, stderr)
	}
	// A key file that is not the ring's key 0 is another node's.
	other, _ := secrets.NewServerKey()
	if err := os.WriteFile(n.keyFile, []byte(base64.StdEncoding.EncodeToString(other)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, stderr, _ = n.check(t)
	if code != 1 || out != "custody=file\nkey=unusable\nresult=failed\n" || !strings.Contains(stderr, "is not key 0 of the ring") {
		t.Fatalf("exit %d:\n%s\n%s", code, out, stderr)
	}
}

// What the command may not read it reports, checks nothing, and exits 3.
// It never makes a key, as sandboxd does on a first boot.
func TestSealedCheckNotChecked(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, n sealedNode)
		code  int
		want  string
	}{
		{name: "wrapped custody", setup: func(t *testing.T, n sealedNode) {
			t.Setenv("SB_CREDENTIAL_KEY_CUSTODY", "wrapped")
			t.Setenv("SB_SECRET_PROVIDER", "awskms")
			t.Setenv("SB_SECRET_AWS_KMS_KEY_ID", "alias/aerolvm")
			_ = os.Remove(n.keyFile)
		}, code: exitNotChecked, want: "custody=wrapped\nresult=not_checked\n"},
		{name: "only a wrapped key", setup: func(t *testing.T, n sealedNode) {
			if err := os.Rename(n.keyFile, n.keyFile+".wrapped"); err != nil {
				t.Fatal(err)
			}
		}, code: exitNotChecked, want: "custody=wrapped\nresult=not_checked\n"},
		{name: "no key", setup: func(t *testing.T, n sealedNode) {
			_ = os.Remove(n.keyFile)
		}, code: exitNotChecked, want: "custody=file\nkey=missing\nresult=not_checked\n"},
		{name: "a key file that is not a key", setup: func(t *testing.T, n sealedNode) {
			if err := os.WriteFile(n.keyFile, []byte("not a key"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, code: 1, want: "custody=file\nkey=unusable\nresult=failed\n"},
		{name: "a key file it cannot read", setup: func(t *testing.T, n sealedNode) {
			_ = os.Remove(n.keyFile)
			if err := os.Mkdir(n.keyFile, 0o700); err != nil {
				t.Fatal(err)
			}
		}, code: 1, want: "custody=file\nkey=unusable\nresult=failed\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newSealedNode(t)
			tc.setup(t, n)
			code, out, stderr, report := n.check(t)
			if code != tc.code || out != tc.want || report != out {
				t.Fatalf("exit %d:\n%s\n%s\nreport:\n%s", code, out, stderr, report)
			}
			if info, err := os.Stat(n.keyFile); tc.name == "no key" && err == nil {
				t.Fatalf("sealed-check made a key file: %v", info.Mode())
			}
		})
	}
}

// A run that cannot check writes its error as the report and exits 1; a
// usage error exits 2 and still writes the report, wherever the flag is.
func TestSealedCheckErrors(t *testing.T) {
	n := newSealedNode(t)
	code, out, stderr, report := n.check(t, "--state-db", filepath.Join(n.dir, "none.db"))
	if code != 1 || out != "" || !strings.HasPrefix(report, "sandboxd sealed-check: open the database read only:") || !strings.Contains(stderr, report) {
		t.Fatalf("exit %d:\n%s\n%s\nreport %q", code, out, stderr, report)
	}

	rep := filepath.Join(t.TempDir(), "termination-log")
	var stderrB bytes.Buffer
	if code := runSealedCheckCLI([]string{"--bogus", "--report-file", rep}, &bytes.Buffer{}, &stderrB); code != 2 {
		t.Fatalf("usage exit %d", code)
	}
	if raw, _ := os.ReadFile(rep); string(raw) != "sandboxd sealed-check: flag provided but not defined: -bogus\n" {
		t.Fatalf("usage report %q", raw)
	}
	var help bytes.Buffer
	if code := runSealedCheckCLI([]string{"--help", "--report-file", rep + ".help"}, &help, &stderrB); code != 0 || help.String() != sealedCheckUsage {
		t.Fatalf("help exit %d", code)
	}
	if _, err := os.Stat(rep + ".help"); !os.IsNotExist(err) {
		t.Fatal("--help wrote a report")
	}
	// A report it cannot write fails a run that would have passed.
	code = runSealedCheckCLI([]string{"--env-file", n.env, "--report-file", filepath.Join(n.dir, "no", "such", "dir", "log")}, &bytes.Buffer{}, &stderrB)
	if code != 1 || !strings.Contains(stderrB.String(), "--report-file") {
		t.Fatalf("unwritable report: exit %d\n%s", code, stderrB.String())
	}
}

// Every page is read, not only the first: with a page of 1, 2 or 3 and
// three sandboxes, each kind's count is still 3, and both cluster-secret
// copies are counted.
func TestSealedCheckReadsEveryPage(t *testing.T) {
	n := newSealedNode(t)
	c, err := secrets.NewCipherFromKey(n.key)
	if err != nil {
		t.Fatal(err)
	}
	n.fill(t, c, "sb-c")
	want := strings.ReplaceAll(sealedAllOpen, ".opened=2\n", ".opened=3\n")
	old := sealedPage
	t.Cleanup(func() { sealedPage = old })
	for _, page := range []int{1, 2, 3} {
		sealedPage = page
		if code, out, stderr, _ := n.check(t); code != 0 || out != want {
			t.Fatalf("page %d: exit %d:\n%s\nwant:\n%s\n%s", page, code, out, want, stderr)
		}
	}
}

// A cluster-secret copy that fails is enough for result=failed, when every
// other value opens: a copy sealed under another key, and an empty copy
// (the store never writes one, so a restore that has one lost it).
func TestSealedCheckFailsOnAClusterSecretAlone(t *testing.T) {
	const want = `custody=file
result=failed
sealed.cluster_secrets.failed=1
sealed.cluster_secrets.not_checked=1
sealed.cluster_secrets.opened=0
sealed.env.failed=0
sealed.env.opened=2
sealed.mounts.failed=0
sealed.mounts.opened=2
sealed.registry_auth.failed=0
sealed.registry_auth.opened=2
sealed.toolbox_token.failed=0
sealed.toolbox_token.opened=2
`
	// Each case swaps the server-key copy's bytes in place. The store
	// would never write either, so the row is set with SQL.
	for _, tc := range []struct {
		name    string
		payload func(t *testing.T) []byte
	}{
		{"a copy under another key", func(t *testing.T) []byte {
			key, _ := secrets.NewServerKey()
			other, err := secrets.NewCipherFromKey(key)
			if err != nil {
				t.Fatal(err)
			}
			b := secrets.SealBinding{SandboxID: "sb-a", IncarnationID: "inc-sb-a", Ref: secrets.FormatRef("sb-a", "inc-sb-a", 1), Version: 1, Generation: 1}
			sealed, err := secrets.SealRawEnvelopeBound(other, []byte(`{"env":{"K":"`+sealedMarker+`"}}`), []string{"n1"}, b)
			if err != nil {
				t.Fatal(err)
			}
			return sealed
		}},
		{"an empty copy", func(*testing.T) []byte { return []byte{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newSealedNode(t)
			db, err := sql.Open("sqlite3", n.db)
			if err != nil {
				t.Fatal(err)
			}
			res, err := db.Exec(`UPDATE cluster_secrets SET sealed_payload = ? WHERE sandbox_id = 'sb-a'`, tc.payload(t))
			if err != nil {
				t.Fatal(err)
			}
			if rows, _ := res.RowsAffected(); rows != 1 {
				t.Fatalf("changed %d copies", rows)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			code, out, stderr, report := n.check(t)
			if code != 1 || out != want || report != out {
				t.Fatalf("exit %d:\n%s\nwant:\n%s\n%s", code, out, want, stderr)
			}
		})
	}
}
