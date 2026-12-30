package nodeops

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/aerol-ai/microvm/pkg/backupcrypt"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

const testBackupKeyID = "1234abcd-12ab-34cd-56ef-1234567890ab"

// countingKMS is the repo's offline KMS, with call counts and an Encrypt
// that can fail.
type countingKMS struct {
	*secrets.FakeAWSKMSAPI
	encErr             error
	encrypts, decrypts atomic.Int32
}

func (k *countingKMS) Encrypt(ctx context.Context, in *kms.EncryptInput, o ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	k.encrypts.Add(1)
	if k.encErr != nil {
		return nil, k.encErr
	}
	asked := *in
	asked.KeyId = aws.String(testBackupKeyID)
	return k.FakeAWSKMSAPI.Encrypt(ctx, &asked, o...)
}

func (k *countingKMS) Decrypt(ctx context.Context, in *kms.DecryptInput, o ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	k.decrypts.Add(1)
	asked := *in
	asked.KeyId = aws.String(testBackupKeyID)
	return k.FakeAWSKMSAPI.Decrypt(ctx, &asked, o...)
}

// backupKeys are the plan's two recipients (#2667): the customer's
// post-quantum age key and the operator's KMS key, on an offline KMS.
type backupKeys struct {
	rs       []backupcrypt.Recipient
	customer *age.HybridIdentity
	kms      *countingKMS
	arn      string
}

func newBackupKeys(t *testing.T) backupKeys {
	t.Helper()
	cust, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	k := &countingKMS{FakeAWSKMSAPI: secrets.NewFakeAWSKMSAPI()}
	k.AddKey(testBackupKeyID) // the offline KMS's own ARN for it; the cell names it as an operator does
	arn := "arn:aws:kms:eu-west-1:111122223333:key/" + testBackupKeyID
	t.Cleanup(backupcrypt.SetKMSForTest(k))
	rs, err := backupcrypt.ParseRecipients("customer=" + cust.Recipient().String() + ",operator=awskms:" + arn)
	if err != nil {
		t.Fatal(err)
	}
	return backupKeys{rs: rs, customer: cust, kms: k, arn: arn}
}

func (k backupKeys) operator(t *testing.T) age.Identity {
	t.Helper()
	id, err := backupcrypt.NewKMSIdentity(context.Background(), k.arn)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// newCellNode is a node with a CA bundle, so it has a cluster id: a KMS
// recipient binds each backup to it.
func newCellNode(t *testing.T) node {
	t.Helper()
	tls := filepath.Join(t.TempDir(), "tls")
	write(t, filepath.Join(tls, "ca.crt"), string(caPEM(t, "bank root")))
	return newDefaultNode(t, "SB_NODE_ID=node-a\nSB_CLUSTER_TLS_DIR="+tls+"\n")
}

// manifestOf opens an archive with ids and returns its manifest.
func manifestOf(t *testing.T, path string, ids ...age.Identity) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	plain, _, err := backupcrypt.Open(f, ids)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(plain)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("no manifest: %v", err)
		}
		if h.Name == "./"+manifestName {
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
	}
}

// A backup with recipients is an age file from its first byte: the file
// the writer stages is never the plain archive. Either recipient's key
// restores it alone; with no key or another key, the node is left as it
// was.
func TestEncryptedBackupRestoresWithEitherKey(t *testing.T) {
	keys := newBackupKeys(t)
	src := newCellNode(t)
	makeDB(t, filepath.Join(src.lib, "state.db"), "restored")
	write(t, filepath.Join(src.lib, keyName), "plain-server-key")
	outDir := filepath.Join(src.dir, "out")

	var staged []string
	reset := SetArchiveWrittenHookForTest(func(tmp string) {
		if filepath.Dir(tmp) != outDir {
			t.Errorf("the archive was staged in %s, not next to its output", filepath.Dir(tmp))
		}
		staged = append(staged, plainArchivesIn(t, filepath.Dir(tmp))...)
		if head := firstBytes(t, tmp, 22); head != "age-encryption.org/v1\n" {
			t.Errorf("the staged archive starts %q, not the age header", head)
		}
	})
	res := src.backup(t, BackupOptions{Recipients: keys.rs})
	reset()
	if len(staged) != 0 {
		t.Fatalf("plain archives in the staging folder while the backup was written: %v", staged)
	}
	if res.Format != backupcrypt.FormatAge || keys.kms.encrypts.Load() != 1 {
		t.Fatalf("format %q, %d KMS Encrypt calls; want %q and one", res.Format, keys.kms.encrypts.Load(), backupcrypt.FormatAge)
	}
	raw := read(t, res.Output)
	if strings.Contains(raw, "plain-server-key") || strings.Contains(raw, "SB_NODE_ID") {
		t.Fatal("the encrypted backup holds the server key or the env in plain text")
	}
	if m := manifestOf(t, res.Output, keys.customer); !strings.Contains(m, "encrypted_for="+backupcrypt.Describe(keys.rs)+"\n") {
		t.Fatalf("the manifest does not name the recipients:\n%s", m)
	}

	stranger, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		ids  []age.Identity
		want error
	}{
		{name: "no key", want: backupcrypt.ErrNoIdentity},
		{name: "another key", ids: []age.Identity{stranger}, want: backupcrypt.ErrWrongIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			lib := filepath.Join(dst, "var", "lib", "sandboxd")
			write(t, filepath.Join(lib, "state.db"), "keep")
			_, out, err := restore(t, RestoreOptions{Input: res.Output, TargetRoot: dst, Identities: tc.ids})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v\n%s", err, tc.want, out)
			}
			if read(t, filepath.Join(lib, "state.db")) != "keep" {
				t.Fatal("the node changed before the archive was refused")
			}
		})
	}
	before := keys.kms.decrypts.Load()
	for name, id := range map[string]age.Identity{"customer": keys.customer, "operator": keys.operator(t)} {
		t.Run(name, func(t *testing.T) {
			dst := t.TempDir()
			if _, out, err := restore(t, RestoreOptions{Input: res.Output, TargetRoot: dst, Identities: []age.Identity{id}}); err != nil {
				t.Fatalf("restore: %v\n%s", err, out)
			}
			lib := filepath.Join(dst, "var", "lib", "sandboxd")
			if got := dbRows(t, filepath.Join(lib, "state.db")); strings.Join(got, ",") != "restored" {
				t.Fatalf("state.db rows %v, want the archive's", got)
			}
			if got := read(t, filepath.Join(lib, keyName)); got != "plain-server-key" {
				t.Fatalf("server key %q, want the archive's", got)
			}
		})
	}
	// The scan, then the extract: one KMS Decrypt each.
	if n := keys.kms.decrypts.Load() - before; n != 2 {
		t.Fatalf("the operator's restore asked KMS %d times, want 2", n)
	}
}

// Fail closed: with a KMS recipient, a failed KMS call or a node with no
// cluster id fails the backup, and leaves no file. It never falls back to
// plain or to the customer's key alone.
func TestEncryptedBackupFailsClosed(t *testing.T) {
	keys := newBackupKeys(t)
	keys.kms.encErr = errors.New("AccessDeniedException")
	for _, tc := range []struct {
		name string
		n    node
		say  string
	}{
		{name: "KMS refuses", n: newCellNode(t), say: "AccessDeniedException"},
		{name: "no cluster id", n: newDefaultNode(t, "SB_NODE_ID=node-a\n"), say: "no cluster id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(tc.n.dir, "out", "backup.tgz")
			o := BackupOptions{Recipients: keys.rs, Output: out, ConfigDir: tc.n.etc, Host: &fakeHost{},
				StateDB: filepath.Join(tc.n.lib, "state.db"), RaftDir: filepath.Join(tc.n.lib, "raft")}
			o.hostname = func() (string, error) { return "node-a.example", nil }
			if _, err := Backup(context.Background(), o); err == nil || !strings.Contains(err.Error(), tc.say) {
				t.Fatalf("err = %v, want it to say %q", err, tc.say)
			}
			if left, _ := os.ReadDir(filepath.Dir(out)); len(left) != 0 {
				t.Fatalf("left %v", left)
			}
		})
	}
}

// With no recipients the backup is the plain tar.gz it always was, and the
// same staging check sees it: the check above can fail.
func TestPlainBackupIsStagedPlain(t *testing.T) {
	src := newDefaultNode(t, "SB_NODE_ID=node-a\n")
	var staged []string
	reset := SetArchiveWrittenHookForTest(func(tmp string) { staged = plainArchivesIn(t, filepath.Dir(tmp)) })
	defer reset()
	res := src.backup(t, BackupOptions{})
	if res.Format != backupcrypt.FormatPlain || len(staged) != 1 {
		t.Fatalf("format %q, plain files staged %v; want %q and the archive", res.Format, staged, backupcrypt.FormatPlain)
	}
	if strings.Contains(manifestOf(t, res.Output), "encrypted_for=") {
		t.Fatal("a plain backup's manifest names recipients")
	}
}

// plainArchivesIn lists the files under dir that start as a gzip stream:
// a plain archive, or a piece of one.
func plainArchivesIn(t *testing.T, dir string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		if firstBytes(t, p, 2) == "\x1f\x8b" {
			found = append(found, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func firstBytes(t *testing.T, path string, n int) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := make([]byte, n)
	k, _ := io.ReadFull(f, b)
	return string(b[:k])
}

// A bootstrap checks the SHA-256 of the encrypted file, as the backup job
// recorded it, then opens it with a recipient's key. With no key that
// opens it, it refuses (NoBackupKey) before it writes anything.
func TestBootstrapAnEncryptedBackup(t *testing.T) {
	keys := newBackupKeys(t)
	b := newCellBackup(t, cellOpts{nodeKeyLink: true, recipients: keys.rs})
	stranger, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		ids  []age.Identity
	}{
		{name: "no key"},
		{name: "another key", ids: []age.Identity{stranger}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := b.opts(t)
			o.TargetRoot, o.Identities = t.TempDir(), tc.ids
			_, out, err := bootstrap(t, o)
			var refused *RefusalError
			if !errors.As(err, &refused) || refused.Code != RefusedNoBackupKey {
				t.Fatalf("err = %v, want a %s refusal\n%s", err, RefusedNoBackupKey, out)
			}
			if !strings.Contains(refused.Msg, "--identity") {
				t.Fatalf("the refusal %q does not name the fix", refused.Msg)
			}
			if got := tree(t, o.TargetRoot); len(got) != 1 {
				t.Fatalf("the refusal left %v on an empty disk", got)
			}
		})
	}
	o := b.opts(t)
	o.TargetRoot, o.Identities = t.TempDir(), []age.Identity{stranger, keys.operator(t)}
	if _, out, err := bootstrap(t, o); err != nil {
		t.Fatalf("bootstrap with the operator's key: %v\n%s", err, out)
	}
	if rows := dbRows(t, filepath.Join(o.TargetRoot, "var", "lib", "sandboxd", "state.db")); strings.Join(rows, ",") != "sandbox-1,sandbox-2" {
		t.Fatalf("restored rows = %v", rows)
	}

	// A file that is no backup at all, with the right SHA-256, is still a
	// bad archive.
	o = b.opts(t)
	o.TargetRoot = t.TempDir()
	o.Input += ".junk"
	write(t, o.Input, "junk")
	o.SHA256, _ = fileSHA256(o.Input)
	_, _, err = bootstrap(t, o)
	var refused *RefusalError
	if !errors.As(err, &refused) || refused.Code != RefusedBadArchive {
		t.Fatalf("err = %v, want %s", err, RefusedBadArchive)
	}
}

// The writer passes an encryption failure up, and leaves no file.
func TestEncryptedBackupWriterFailsCleanly(t *testing.T) {
	w := &archiveWriter{dirs: map[string]bool{}, recipients: []backupcrypt.Recipient{{Name: "broken"}}}
	out := filepath.Join(t.TempDir(), "b.tgz")
	if _, err := w.write(out, []byte("x=y\n"), nil); err == nil {
		t.Fatal("a recipient with no key wrote an archive")
	}
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(out), "*")); len(m) != 0 {
		t.Fatalf("left %v", m)
	}
}

// A bootstrap names its cell (--cluster-id): the KMS key opens only a
// stanza for it, and another cell's backup is refused as one, before
// anything is written.
func TestBootstrapPinsTheCell(t *testing.T) {
	keys := newBackupKeys(t)
	b := newCellBackup(t, cellOpts{nodeKeyLink: true, recipients: keys.rs})
	o := b.opts(t)
	o.TargetRoot, o.Identities = t.TempDir(), []age.Identity{keys.operator(t)}
	o.ClusterID = "sha256:" + strings.Repeat("b", 64)
	before := keys.kms.decrypts.Load()
	_, out, err := bootstrap(t, o)
	var refused *RefusalError
	if !errors.As(err, &refused) || refused.Code != RefusedClusterID || !strings.Contains(refused.Msg, "its KMS stanza is for cell") {
		t.Fatalf("err = %v, want a %s refusal from the stanza\n%s", err, RefusedClusterID, out)
	}
	if keys.kms.decrypts.Load() != before {
		t.Fatal("another cell's stanza went to KMS")
	}
	if got := tree(t, o.TargetRoot); len(got) != 1 {
		t.Fatalf("the refusal left %v", got)
	}
}

// A key given and a plain archive in its place is refused, by restore and
// by bootstrap: a swapped file is not restored as the encrypted backup.
func TestPlainArchiveWithAKeyIsRefused(t *testing.T) {
	keys := newBackupKeys(t)
	src := newCellNode(t)
	plain := src.backup(t, BackupOptions{}).Output
	_, out, err := restore(t, RestoreOptions{Input: plain, TargetRoot: t.TempDir(), Identities: []age.Identity{keys.customer}})
	if !errors.Is(err, backupcrypt.ErrNotEncrypted) {
		t.Fatalf("restore: %v, want %v\n%s", err, backupcrypt.ErrNotEncrypted, out)
	}
	b := newCellBackup(t, cellOpts{nodeKeyLink: true})
	o := b.opts(t)
	o.TargetRoot, o.Identities = t.TempDir(), []age.Identity{keys.customer}
	_, _, err = bootstrap(t, o)
	var refused *RefusalError
	if !errors.As(err, &refused) || refused.Code != RefusedBadArchive || !strings.Contains(refused.Msg, "not encrypted") {
		t.Fatalf("bootstrap: %v, want %s", err, RefusedBadArchive)
	}
}

// An age file around an archive whose manifest names no recipients was
// not written by a server (anyone with a public key can make one): it is
// refused. A decrypted copy (plain, encrypted_for in its manifest)
// restores, with a note.
func TestEncryptedForMustMatchTheFormat(t *testing.T) {
	keys := newBackupKeys(t)
	src := newCellNode(t)
	makeDB(t, filepath.Join(src.lib, "state.db"), "restored")
	plain := src.backup(t, BackupOptions{}).Output
	raw, err := os.ReadFile(plain)
	if err != nil {
		t.Fatal(err)
	}
	minted := filepath.Join(t.TempDir(), "minted.tgz.age")
	f, err := os.Create(minted)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := backupcrypt.ParseRecipients("customer=" + keys.customer.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	w, err := backupcrypt.Encrypt(context.Background(), f, rs, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	_, out, err := restore(t, RestoreOptions{Input: minted, TargetRoot: t.TempDir(), Identities: []age.Identity{keys.customer}})
	if err == nil || !strings.Contains(err.Error(), "names no recipients") {
		t.Fatalf("an age file with no encrypted_for: %v\n%s", err, out)
	}

	enc := src.backup(t, BackupOptions{Recipients: keys.rs, Output: filepath.Join(src.dir, "out", "enc.tgz.age")}).Output
	ef, err := os.Open(enc)
	if err != nil {
		t.Fatal(err)
	}
	defer ef.Close()
	pr, _, err := backupcrypt.Open(ef, []age.Identity{keys.customer})
	if err != nil {
		t.Fatal(err)
	}
	decrypted := filepath.Join(t.TempDir(), "decrypted.tgz")
	body, err := io.ReadAll(pr)
	if err != nil {
		t.Fatal(err)
	}
	write(t, decrypted, string(body))
	// A decrypted copy restores only with the SHA-256 the decrypt printed:
	// anyone who can write the bucket could forge a plain archive that
	// claims to be one.
	dst := t.TempDir()
	lib := filepath.Join(dst, "var", "lib", "sandboxd")
	write(t, filepath.Join(lib, "state.db"), "keep")
	_, out, err = restore(t, RestoreOptions{Input: decrypted, TargetRoot: dst})
	if !errors.Is(err, ErrDecryptedCopyNeedsSHA256) || !strings.Contains(err.Error(), "aerolvm backup decrypt printed") {
		t.Fatalf("a decrypted copy with no --sha256: %v\n%s", err, out)
	}
	if read(t, filepath.Join(lib, "state.db")) != "keep" {
		t.Fatal("the node changed before the copy was refused")
	}
	if _, _, err = restore(t, RestoreOptions{Input: decrypted, TargetRoot: dst, SHA256: strings.Repeat("0", 64)}); err == nil || !strings.Contains(err.Error(), "a damaged or wrong file") {
		t.Fatalf("a decrypted copy with another SHA-256: %v", err)
	}
	if _, _, err = restore(t, RestoreOptions{Input: decrypted, TargetRoot: dst, SHA256: "xyz"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("--sha256 xyz: %v", err)
	}
	sum, err := fileSHA256(decrypted)
	if err != nil {
		t.Fatal(err)
	}
	_, out, err = restore(t, RestoreOptions{Input: decrypted, TargetRoot: dst, SHA256: strings.ToUpper(sum)})
	if err != nil || !strings.Contains(out, "is a decrypted copy of a backup encrypted for customer=") {
		t.Fatalf("a decrypted copy with its SHA-256: %v\n%s", err, out)
	}
	if got := dbRows(t, filepath.Join(lib, "state.db")); strings.Join(got, ",") != "restored" {
		t.Fatalf("state.db rows %v", got)
	}
}
