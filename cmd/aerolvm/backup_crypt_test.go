package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agelib "filippo.io/age"

	"github.com/aerol-ai/microvm/pkg/backupcrypt"
	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// tarGz is a gzipped tar of entries, in order (name, body pairs).
func tarGz(t *testing.T, entries ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for i := 0; i < len(entries); i += 2 {
		body := entries[i+1]
		if err := tw.WriteHeader(&tar.Header{Name: entries[i], Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// encryptedBackup is a backup as a server with SB_BACKUP_RECIPIENTS writes
// it, its plain archive, its recipients line, and a key file that opens it.
type encryptedBackup struct {
	sealed, plain []byte
	recipients    string
	// recipientLine is its SB_BACKUP_RECIPIENTS: public keys only.
	recipientLine string
	keyFile       string
}

func newEncryptedBackup(t *testing.T, dir string) encryptedBackup {
	t.Helper()
	cust, err := agelib.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	eb := newEncryptedBackupFor(t, "customer="+cust.Recipient().String())
	eb.keyFile = filepath.Join(dir, "customer.key")
	if err := os.WriteFile(eb.keyFile, []byte("# public key: "+cust.Recipient().String()+"\n"+cust.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return eb
}

// newEncryptedBackupFor is a backup encrypted for line's public keys: what
// anyone who holds them can make.
func newEncryptedBackupFor(t *testing.T, line string) encryptedBackup {
	t.Helper()
	rs, err := backupcrypt.ParseRecipients(line)
	if err != nil {
		t.Fatal(err)
	}
	desc := backupcrypt.Describe(rs)
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	plain := tarGz(t, backupManifestName, "hostname=node-a\nsandboxd_version=v0.8.1\nencrypted_for="+desc+"\n",
		"./var/lib/sandboxd/state.db", strings.Repeat("db", 40000)+hex.EncodeToString(b))
	var sealed bytes.Buffer
	w, err := backupcrypt.Encrypt(context.Background(), &sealed, rs, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return encryptedBackup{sealed: sealed.Bytes(), plain: plain, recipients: desc, recipientLine: line}
}

func writeFile(t *testing.T, path string, b []byte) string {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A server that encrypts its backups: the CLI keeps the encrypted file as
// it came (its SHA-256 is the server's), and says whom it is for.
func TestBackupVerbEncrypted(t *testing.T) {
	h, f, dir := backupHarness(t)
	eb := newEncryptedBackup(t, dir)
	f.encrypted, f.recipients = eb.sealed, eb.recipients
	out := filepath.Join(dir, "server-0.tar.gz.age")
	if code := h.run("backup", "--node", "server-0", "--output", out); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	if got, _ := os.ReadFile(out); !bytes.Equal(got, eb.sealed) {
		t.Fatal("the CLI did not keep the encrypted file as it came")
	}
	if want := "encrypted it for " + eb.recipients; !strings.Contains(h.stdout.String(), want) {
		t.Fatalf("no %q in\n%s", want, h.stdout.String())
	}
	out2 := filepath.Join(dir, "again.tar.gz.age")
	if code := h.run("backup", "--node", "server-0", "--output", out2, "--json"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var res backupResult
	h.jsonOut(&res)
	if res.Format != backupwire.FormatEncrypted || res.Recipients != eb.recipients {
		t.Fatalf("--json = %+v", res)
	}
}

func TestBackupDecrypt(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	eb := newEncryptedBackup(t, dir)
	in := writeFile(t, filepath.Join(dir, "b.tar.gz.age"), eb.sealed)
	inSum := sha256.Sum256(eb.sealed)
	recorded := hex.EncodeToString(inSum[:]) // what the backup job recorded
	out := filepath.Join(dir, "b.tar.gz")
	if code := h.run("backup", "decrypt", "--input", in, "--output", out, "--identity", eb.keyFile, "--sha256", strings.ToUpper(recorded)); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	got, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(got, eb.plain) {
		t.Fatalf("wrote %d bytes, %v; want the plain archive", len(got), err)
	}
	if info, _ := os.Stat(out); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
	sum := sha256.Sum256(eb.plain)
	if want := "sha256 " + hex.EncodeToString(sum[:]); !strings.Contains(h.stdout.String(), want) {
		t.Fatalf("no %q in\n%s", want, h.stdout.String())
	}
	// Beside it, as sha256sum writes it: what a restore of the copy needs.
	if got, err := os.ReadFile(out + ".sha256"); err != nil || string(got) != hex.EncodeToString(sum[:])+"  b.tar.gz\n" {
		t.Fatalf("%s.sha256 = %q, %v", out, got, err)
	}
	out2 := filepath.Join(dir, "b2.tar.gz")
	if code := h.run("backup", "decrypt", "--input", in, "--output", out2, "--identity", eb.keyFile, "--sha256", recorded, "--json"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var res backupDecryptResult
	h.jsonOut(&res)
	if res.SHA256 != hex.EncodeToString(sum[:]) || res.Bytes != int64(len(eb.plain)) || res.Output != out2 || res.SHA256File != out2+".sha256" || res.InputSHA256 != recorded {
		t.Fatalf("--json = %+v", res)
	}
	// Only with the flag that says so, a file is opened unchecked.
	out4 := filepath.Join(dir, "b4.tar.gz")
	if code := h.run("backup", "decrypt", "--input", in, "--output", out4, "--identity", eb.keyFile, "--insecure-no-input-sha256"); code != exitOK {
		t.Fatal(h.transcript(code))
	}

	stranger, _ := agelib.GenerateHybridIdentity()
	otherKey := writeFile(t, filepath.Join(dir, "other.key"), []byte(stranger.String()+"\n"))
	cut := writeFile(t, filepath.Join(dir, "cut.age"), eb.sealed[:len(eb.sealed)-40])
	plainIn := writeFile(t, filepath.Join(dir, "plain.tar.gz"), eb.plain)
	// A file someone put in the bucket, made with the customer's public
	// key: it opens, and it is not the backup the job recorded.
	forged := writeFile(t, filepath.Join(dir, "forged.age"), newEncryptedBackupFor(t, eb.recipientLine).sealed)
	unchecked := "--insecure-no-input-sha256"
	for _, tc := range []struct {
		name string
		args []string
		code int
		say  string
	}{
		{name: "a forged file", args: []string{"--input", forged, "--identity", eb.keyFile, "--sha256", recorded}, code: exitError, say: "not the backup the job stored; nothing was kept"},
		{name: "no --sha256", args: []string{"--input", in, "--identity", eb.keyFile}, code: exitUsage, say: "--sha256 is required"},
		{name: "a bad --sha256", args: []string{"--input", in, "--identity", eb.keyFile, "--sha256", "xyz"}, code: exitUsage, say: "--sha256 must be"},
		{name: "another key", args: []string{"--input", in, "--identity", otherKey, "--sha256", recorded}, code: exitError, say: "none of the keys given opens it"},
		{name: "a cut file", args: []string{"--input", cut, "--identity", eb.keyFile, unchecked}, code: exitError, say: "did not open to the end"},
		{name: "a plain file", args: []string{"--input", plainIn, "--identity", eb.keyFile, unchecked}, code: exitError, say: "not encrypted"},
		{name: "a missing file", args: []string{"--input", filepath.Join(dir, "none"), "--identity", eb.keyFile, unchecked}, code: exitError, say: "no such file"},
		{name: "no key", args: []string{"--input", in, unchecked}, code: exitUsage, say: "--identity is required"},
		{name: "a bad key file", args: []string{"--input", in, "--identity", in, unchecked}, code: exitUsage, say: "not a file of age secret keys"},
		{name: "no input", args: []string{"--identity", eb.keyFile, unchecked}, code: exitUsage, say: "--input"},
		{name: "an extra argument", args: []string{"--input", in, "--identity", eb.keyFile, unchecked, "extra"}, code: exitUsage, say: "unexpected argument"},
		{name: "a bad flag", args: []string{"--bad"}, code: exitUsage, say: "-bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := filepath.Join(t.TempDir(), "out.tar.gz")
			args := append([]string{"backup", "decrypt", "--output", o}, tc.args...)
			if tc.name == "no input" {
				args = append([]string{"backup", "decrypt"}, tc.args...)
			}
			code := h.run(args...)
			if code != tc.code || !strings.Contains(h.stderr.String(), tc.say) {
				t.Fatalf("exit %d, want %d saying %q: %s", code, tc.code, tc.say, h.transcript(code))
			}
			if left, _ := filepath.Glob(filepath.Join(filepath.Dir(o), "*")); len(left) != 0 {
				t.Fatalf("left %v", left)
			}
		})
	}
	if code := h.run("backup", "decrypt", "--input", in, "--output", out, "--identity", eb.keyFile, "--sha256", recorded); code != exitUsage {
		t.Fatalf("over an existing file: %s", h.transcript(code))
	}
	out3 := filepath.Join(dir, "b3.tar.gz")
	writeFile(t, out3+".sha256", []byte("someone else's"))
	if code := h.run("backup", "decrypt", "--input", in, "--output", out3, "--identity", eb.keyFile, "--sha256", recorded); code != exitUsage {
		t.Fatalf("over an existing .sha256: %s", h.transcript(code))
	}
	if _, err := os.Stat(out3); err == nil {
		t.Fatal("wrote the output beside someone else's .sha256")
	}
}

func TestBackupVerify(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	eb := newEncryptedBackup(t, dir)
	in := writeFile(t, filepath.Join(dir, "b.tar.gz.age"), eb.sealed)
	if code := h.run("backup", "verify", "--input", in, "--identity", eb.keyFile); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	for _, want := range []string{"opens (tar.gz+age): 2 entries", "hostname=node-a", "encrypted_for=" + eb.recipients} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("no %q in\n%s", want, h.stdout.String())
		}
	}
	plainIn := writeFile(t, filepath.Join(dir, "plain.tar.gz"), eb.plain)
	if code := h.run("backup", "verify", "--input", plainIn, "--json"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var res backupVerifyResult
	h.jsonOut(&res)
	if res.Format != backupwire.FormatPlain || res.Entries != 2 || res.Manifest["sandboxd_version"] != "v0.8.1" {
		t.Fatalf("--json = %+v", res)
	}

	noManifest := writeFile(t, filepath.Join(dir, "nomanifest.tar.gz"), tarGz(t, "./etc/sandboxd/sandboxd.env", "x"))
	badTar := writeFile(t, filepath.Join(dir, "badtar.tar.gz"), func() []byte {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		_, _ = zw.Write(bytes.Repeat([]byte{0xff}, 1024))
		_ = zw.Close()
		return b.Bytes()
	}())
	badGzip := writeFile(t, filepath.Join(dir, "badgzip.tar.gz"), append([]byte{0x1f, 0x8b}, bytes.Repeat([]byte{0}, 30)...))
	cut := writeFile(t, filepath.Join(dir, "cut.tar.gz"), eb.plain[:len(eb.plain)/2])
	for _, tc := range []struct {
		name string
		args []string
		code int
		say  string
	}{
		{name: "encrypted, no key", args: []string{"--input", in}, code: exitError, say: "no key was given"},
		{name: "no manifest", args: []string{"--input", noManifest}, code: exitError, say: "not a sandboxd backup"},
		{name: "not a tar", args: []string{"--input", badTar}, code: exitError, say: "read entry 1"},
		{name: "not gzip inside", args: []string{"--input", badGzip}, code: exitError, say: "not a gzipped tar inside"},
		{name: "cut short", args: []string{"--input", cut}, code: exitError, say: "read"},
		{name: "missing", args: []string{"--input", filepath.Join(dir, "none")}, code: exitError, say: "no such file"},
		{name: "no input", code: exitUsage, say: "--input is required"},
		{name: "a bad key file", args: []string{"--input", in, "--identity", filepath.Join(dir, "none")}, code: exitUsage, say: "--identity"},
		{name: "an extra argument", args: []string{"--input", in, "x"}, code: exitUsage, say: "unexpected argument"},
		{name: "a bad flag", args: []string{"--bad"}, code: exitUsage, say: "-bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code := h.run(append([]string{"backup", "verify"}, tc.args...)...)
			if code != tc.code || !strings.Contains(h.stderr.String(), tc.say) {
				t.Fatalf("exit %d, want %d saying %q: %s", code, tc.code, tc.say, h.transcript(code))
			}
		})
	}
}

// twoFaced is a file that someone writes in place while it is read: the
// recorded backup's bytes at first, a forged file's after a seek back to
// the start, as a second read would see them.
type twoFaced struct {
	r      *bytes.Reader
	forged []byte
}

func (f *twoFaced) Read(p []byte) (int, error) { return f.r.Read(p) }

func (f *twoFaced) Seek(off int64, whence int) (int64, error) {
	f.r = bytes.NewReader(f.forged)
	return f.r.Seek(off, whence)
}

// Decrypt reads its input once, and hashes the very bytes age decrypts: a
// file that changes between two reads cannot pass the check with one
// content and be decrypted with another. A forged file is decrypted in a
// temp file and refused: nothing is kept.
func TestDecryptHashesWhatItDecrypts(t *testing.T) {
	dir := t.TempDir()
	eb := newEncryptedBackup(t, dir)
	forged := newEncryptedBackupFor(t, eb.recipientLine)
	ids, err := backupIdentities(context.Background(), []string{eb.keyFile}, "")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(eb.sealed)
	recorded := hex.EncodeToString(sum[:])

	out := filepath.Join(t.TempDir(), "b.tar.gz")
	res, err := decryptFrom(&twoFaced{r: bytes.NewReader(eb.sealed), forged: forged.sealed}, "b.tar.gz.age", out, ids, recorded)
	if err != nil || res.InputSHA256 != recorded {
		t.Fatalf("the recorded file: %v, %+v", err, res)
	}
	if got, _ := os.ReadFile(out); !bytes.Equal(got, eb.plain) {
		t.Fatal("decrypted bytes other than the ones it hashed")
	}

	out2 := filepath.Join(t.TempDir(), "b.tar.gz")
	_, err = decryptFrom(bytes.NewReader(forged.sealed), "forged.age", out2, ids, recorded)
	if err == nil || !strings.Contains(err.Error(), "not the backup the job stored; nothing was kept") {
		t.Fatalf("a forged file: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(out2), "*")); len(left) != 0 {
		t.Fatalf("a refused file left %v", left)
	}
}
