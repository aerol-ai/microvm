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
	}
	if _, err := os.Lstat(output); err == nil {
		return a.usageError(c, verb, "%s exists already; name a new file", output)
	}
	ids, err := backupIdentities(ctx, specs, cell)
	if err != nil {
		return a.usageError(c, verb, "--identity: %v", err)
	}
	res, err := decryptBackup(input, output, ids)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(res)
		return exitOK
	}
	fmt.Fprintf(a.stdout, "wrote %s: %d bytes, sha256 %s\n", res.Output, res.Bytes, res.SHA256)
	fmt.Fprintln(a.stdout, "This is the plain archive: it holds the server's keys. A restore from it checks this SHA-256 (restoreFrom.sha256, --sha256). Delete it when the restore is done.")
	return exitOK
}

// decryptBackup writes the plain archive in input to output. Every chunk is
// checked before output exists: a changed or cut file leaves nothing.
func decryptBackup(input, output string, ids []agelib.Identity) (backupDecryptResult, error) {
	res := backupDecryptResult{Input: input, Output: output}
	in, err := os.Open(input)
	if err != nil {
		return res, err
	}
	defer in.Close()
	plain, format, err := backupcrypt.Open(in, ids)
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
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return res, fmt.Errorf("%s did not open to the end: %w; nothing was kept", input, err)
	}
	if err := os.Link(tmp.Name(), output); err != nil {
		if errors.Is(err, os.ErrExist) {
			return res, fmt.Errorf("%s appeared while the backup was opened; nothing was kept", output)
		}
		return res, err
	}
	res.Bytes, res.SHA256 = n, hex.EncodeToString(h.Sum(nil))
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
