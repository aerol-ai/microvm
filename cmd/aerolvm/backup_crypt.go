package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	agelib "filippo.io/age"

	"github.com/aerol-ai/microvm/pkg/backupcrypt"
	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// aerolvm backup decrypt and aerolvm backup verify: open a backup a server
// encrypted for its SB_BACKUP_RECIPIENTS (#2667), with one recipient's
// key. Offline: no API call, no cell.

// backupManifestName is the archive's first entry (internal/nodeops).
const backupManifestName = "./MANIFEST.txt"

// maxBackupManifest bounds the manifest verify reads: a few hundred lines.
const maxBackupManifest = 1 << 20

// backupDecryptResult is what decrypt --json prints.
type backupDecryptResult struct {
	Input  string `json:"input"`
	Output string `json:"output"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	// SHA256File holds SHA256 beside Output, as sha256sum writes it.
	SHA256File string `json:"sha256_file"`
	// InputSHA256 is the encrypted file's, checked against --sha256.
	InputSHA256 string `json:"input_sha256"`
}

// backupVerifyResult is what verify --json prints.
type backupVerifyResult struct {
	Input    string            `json:"input"`
	Format   string            `json:"format"`
	Entries  int               `json:"entries"`
	Manifest map[string]string `json:"manifest"`
}

// backupIdentities reads each --identity (backupcrypt.ParseIdentity), and
// pins a KMS key to cell (--cluster-id) when it is set.
func backupIdentities(ctx context.Context, specs []string, cell string) ([]agelib.Identity, error) {
	var ids []agelib.Identity
	for _, s := range specs {
		got, err := backupcrypt.ParseIdentity(ctx, s)
		if err != nil {
			return nil, err
		}
		ids = append(ids, got...)
	}
	if cell != "" {
		backupcrypt.PinCell(ids, cell)
	}
	return ids, nil
}

func runBackupDecrypt(ctx context.Context, a *app, args []string) int {
	const verb = "backup decrypt"
	fs, c := a.newFlagSet(verb)
	var input, output string
	var specs stringList
	fs.StringVar(&input, "input", "", "")
	fs.StringVar(&output, "output", "", "")
	fs.Var(&specs, "identity", "")
	var cell string
	fs.StringVar(&cell, "cluster-id", "", "")
	var inputSHA string
	var noInputSHA bool
	fs.StringVar(&inputSHA, "sha256", "", "")
	fs.BoolVar(&noInputSHA, "insecure-no-input-sha256", false, "")
	pos, _, err := parseArgs(fs, args)
	switch {
	case err != nil:
		return a.flagError(c, verb, err)
	case len(pos) > 0:
		return a.usageError(c, verb, "unexpected argument %q", pos[0])
	case input == "" || output == "":
		return a.usageError(c, verb, "--input (the encrypted backup) and --output (the plain file to write) are required")
	case len(specs) == 0:
		return a.usageError(c, verb, "--identity is required: an age key file, or awskms:<key ARN>")
	case inputSHA == "" && !noInputSHA:
		// Anyone who can write the bucket and holds a recipient's public
		// key can make an age file that opens: only the SHA-256 the backup
		// job recorded says it is the backup.
		return a.usageError(c, verb, "--sha256 is required: the backup's SHA-256 as the backup job recorded it (status.backup.lastSuccess.sha256, the object's sha256 metadata, or what aerolvm backup printed). --insecure-no-input-sha256 skips the check")
	case inputSHA != "" && !backupwire.ValidSHA256(strings.ToLower(inputSHA)):
		return a.usageError(c, verb, "--sha256 must be a SHA-256, 64 hex characters")
	}
	for _, p := range []string{output, output + sha256Suffix} {
		if _, err := os.Lstat(p); err == nil {
			return a.usageError(c, verb, "%s exists already; name a new file", p)
		}
	}
	ids, err := backupIdentities(ctx, specs, cell)
	if err != nil {
		return a.usageError(c, verb, "--identity: %v", err)
	}
	res, err := decryptBackup(input, output, ids, strings.ToLower(inputSHA))
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(res)
		return exitOK
	}
	fmt.Fprintf(a.stdout, "wrote %s: %d bytes, sha256 %s\n", res.Output, res.Bytes, res.SHA256)
	fmt.Fprintf(a.stdout, "The SHA-256 is also in %s%s. This is the plain archive: it holds the server's keys. A restore of it needs this SHA-256 (sandboxd restore --sha256, restoreFrom.sha256), and refuses without. Delete it when the restore is done.\n", res.Output, sha256Suffix)
	return exitOK
}

// decryptBackup writes the plain archive in input to output. The input's
// SHA-256 must be wantSHA (the backup job's record); "" skips that
// (--insecure-no-input-sha256). Nothing is kept unless every chunk and
// the SHA-256 checked out.
func decryptBackup(input, output string, ids []agelib.Identity, wantSHA string) (backupDecryptResult, error) {
	in, err := os.Open(input)
	if err != nil {
		return backupDecryptResult{Input: input, Output: output}, err
	}
	defer in.Close()
	return decryptFrom(in, input, output, ids, wantSHA)
}

// decryptFrom is decryptBackup on in. It reads in once: the bytes it
// hashes are the bytes age decrypts (an io.TeeReader), so a file written
// in place while it is read cannot pass the check with one content and be
// decrypted with another. The plain archive waits in a temp file until
// the read ends and the SHA-256 is checked; only then is it linked to
// output.
func decryptFrom(in io.Reader, input, output string, ids []agelib.Identity, wantSHA string) (backupDecryptResult, error) {
	res := backupDecryptResult{Input: input, Output: output}
	ih := sha256.New()
	src := io.TeeReader(in, ih)
	plain, format, err := backupcrypt.Open(src, ids)
	if err != nil {
		return res, err
	}
	if format != backupcrypt.FormatAge {
		return res, fmt.Errorf("%s is not encrypted: it is the plain archive already", input)
	}
	// 0600, next to output, so the link below never crosses a file system.
	tmp, err := os.CreateTemp(filepath.Dir(output), ".aerolvm-decrypt-*")
	if err != nil {
		return res, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), plain)
	if err == nil {
		// Whatever age left unread is hashed too: the check covers the
		// whole file.
		_, err = io.Copy(io.Discard, src)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return res, fmt.Errorf("%s did not open to the end: %w; nothing was kept", input, err)
	}
	res.InputSHA256 = hex.EncodeToString(ih.Sum(nil))
	if wantSHA != "" && res.InputSHA256 != wantSHA {
		return res, fmt.Errorf("%s has SHA-256 %s, not %s: not the backup the job stored; nothing was kept", input, res.InputSHA256, wantSHA)
	}
	if err := os.Link(tmp.Name(), output); err != nil {
		if errors.Is(err, os.ErrExist) {
			return res, fmt.Errorf("%s appeared while the backup was opened; nothing was kept", output)
		}
		return res, err
	}
	res.Bytes, res.SHA256 = n, hex.EncodeToString(h.Sum(nil))
	// Beside the file, as sha256sum writes it: a restore of a decrypted
	// copy needs it (--sha256, restoreFrom.sha256), and refuses without.
	res.SHA256File = output + sha256Suffix
	sumLine := res.SHA256 + "  " + filepath.Base(output) + "\n"
	if err := writeNew(output+sha256Suffix, []byte(sumLine)); err != nil {
		_ = os.Remove(output)
		return res, fmt.Errorf("write %s%s: %w; nothing was kept", output, sha256Suffix, err)
	}
	return res, nil
}

func runBackupVerify(ctx context.Context, a *app, args []string) int {
	const verb = "backup verify"
	fs, c := a.newFlagSet(verb)
	var input string
	var specs stringList
	fs.StringVar(&input, "input", "", "")
	fs.Var(&specs, "identity", "")
	var cell string
	fs.StringVar(&cell, "cluster-id", "", "")
	pos, _, err := parseArgs(fs, args)
	switch {
	case err != nil:
		return a.flagError(c, verb, err)
	case len(pos) > 0:
		return a.usageError(c, verb, "unexpected argument %q", pos[0])
	case input == "":
		return a.usageError(c, verb, "--input is required: the backup to check")
	}
	ids, err := backupIdentities(ctx, specs, cell)
	if err != nil {
		return a.usageError(c, verb, "--identity: %v", err)
	}
	res, err := verifyBackup(input, ids)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(res)
		return exitOK
	}
	fmt.Fprintf(a.stdout, "%s opens (%s): %d entries, every byte read and checked\n", res.Input, res.Format, res.Entries)
	for _, k := range []string{"hostname", "created_utc", "sandboxd_version", "key_custody", "raft_snapshot_index", "encrypted_for"} {
		if v, ok := res.Manifest[k]; ok {
			fmt.Fprintf(a.stdout, "%s=%s\n", k, v)
		}
	}
	return exitOK
}

// verifyBackup opens input and reads it to the end, as a restore's scan
// does: every age chunk, the gzip checksum and every tar entry. It keeps
// the manifest and writes nothing.
func verifyBackup(input string, ids []agelib.Identity) (backupVerifyResult, error) {
	res := backupVerifyResult{Input: input, Manifest: map[string]string{}}
	in, err := os.Open(input)
	if err != nil {
		return res, err
	}
	defer in.Close()
	plain, format, err := backupcrypt.Open(in, ids)
	if err != nil {
		return res, err
	}
	res.Format = format
	gz, err := gzip.NewReader(plain)
	if err != nil {
		return res, fmt.Errorf("%s: not a gzipped tar inside: %w", input, err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return res, fmt.Errorf("%s: read entry %d: %w", input, res.Entries+1, err)
		}
		res.Entries++
		if h.Name == backupManifestName && res.Entries == 1 {
			sc := bufio.NewScanner(io.LimitReader(tr, maxBackupManifest))
			for sc.Scan() {
				if k, v, ok := strings.Cut(sc.Text(), "="); ok {
					res.Manifest[k] = v
				}
			}
			if err := sc.Err(); err != nil {
				return res, fmt.Errorf("%s: read the manifest: %w", input, err)
			}
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return res, fmt.Errorf("%s: read %s: %w", input, h.Name, err)
		}
	}
	if res.Entries == 0 || len(res.Manifest) == 0 {
		return res, fmt.Errorf("%s holds no %s first: not a sandboxd backup", input, backupManifestName)
	}
	return res, nil
}

// sha256Suffix names the file decrypt writes the plain archive's SHA-256
// to, beside it.
const sha256Suffix = ".sha256"

// writeNew writes b to a file that must not exist yet, owner-only.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
