package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

const sealedCheckUsage = `usage: sandboxd sealed-check [--env-file <path>]... [--state-db <path>]
                            [--key-file <path>] [--key-ring <path>] [--report-file <path>]

Opens every value this node's database keeps sealed under the server key,
with that key read the way sandboxd reads it when it starts: each sandbox's
env, mounts, registry auth and toolbox token, and the local copies of
cluster secrets. It prints counts only, as key=value lines, sorted:

  custody=<file|wrapped>
  key=<missing|unusable>        only when the key cannot be read
  result=<ok|failed|not_checked>
  sealed.<kind>.failed=<n>
  sealed.<kind>.not_checked=<n> cluster_secrets only: copies a key store
                                wraps, which the server key cannot check
  sealed.<kind>.opened=<n>

It never prints a value, a sandbox, a name or a key id. It opens the
database read only and writes nothing; it calls no API and no key store.
With key custody "wrapped" the key needs the key store: it prints
custody=wrapped and result=not_checked, and checks nothing.

  --env-file <path>     an env file to read the key settings from (repeatable;
                        default /etc/sandboxd/sandboxd.env, then cluster.env)
  --state-db <path>     the database (default SB_DB_PATH)
  --key-file <path>     the server key file (default
                        SB_CREDENTIAL_ENCRYPTION_KEY_PATH)
  --key-ring <path>     the server key ring (default SB_CREDENTIAL_KEY_RING_PATH,
                        else <key file>.ring)
  --report-file <path>  also write the lines to <path>, or the error's line,
                        at most 4096 bytes (a pod's /dev/termination-log)

Exit status: 0 when every value opened, 1 when one did not or the check
could not run, 2 for a usage error, 3 when nothing was checked (wrapped
custody, or no server key).
`

// exitNotChecked is sealed-check checking nothing: the key is not this
// command's to read.
const exitNotChecked = 3

// sealedPage is how many values sealed-check reads at a time. A var so a
// test can prove the pages after the first are read.
var sealedPage = 500

// sealedCount is one kind's tally.
type sealedCount struct{ opened, failed, notChecked int }

func runSealedCheckCLI(args []string, stdout, stderr io.Writer) int {
	const name = "sandboxd sealed-check"
	var rep reportFile
	var envFiles stringList
	var stateDB, keyFile, keyRing string
	fs := opsFlags(name)
	fs.Var(&envFiles, "env-file", "")
	fs.StringVar(&stateDB, "state-db", "", "")
	fs.StringVar(&keyFile, "key-file", "", "")
	fs.StringVar(&keyRing, "key-ring", "", "")
	fs.StringVar(&rep.path, "report-file", "", "")
	if code, ok, line := parseOpsLine(fs, args, sealedCheckUsage, stdout, stderr); !ok {
		return opsUsageReport(&rep, args, code, line, stderr, name)
	}
	fail := func(err error) int {
		line := fmt.Sprintf("%s: %v", name, err)
		fmt.Fprintln(stderr, line)
		rep.line(line)
		return rep.finish(1, name, stderr)
	}
	if len(envFiles) == 0 {
		envFiles = defaultEnvFiles
	}
	loadEnvFiles(envFiles, func(err error) {
		fmt.Fprintf(stderr, "warning: %v; using the process environment\n", err)
	})
	cfg, err := config.LoadForKeyTool()
	if err != nil {
		return fail(fmt.Errorf("load config: %w", err))
	}
	if stateDB != "" {
		cfg.DBPath = stateDB
	}
	if keyFile != "" {
		cfg.CredentialEncryptionKeyPath = keyFile
	}
	if keyRing != "" {
		cfg.CredentialKeyRingPath = keyRing
	}

	out := rep.tee(stdout)
	c, custody, key, err := sealedCheckCipher(cfg)
	switch {
	case c == nil && err == nil:
		// Nothing this command may open: say which, and check nothing.
		lines := []string{"custody=" + custody, "result=not_checked"}
		if key != "" {
			lines = append(lines, "key="+key)
		}
		printSorted(out, lines)
		return rep.finish(exitNotChecked, name, stderr)
	case err != nil:
		fmt.Fprintf(stderr, "%s: the server key: %v\n", name, err)
		printSorted(out, []string{"custody=" + custody, "key=" + key, "result=failed"})
		return rep.finish(1, name, stderr)
	}

	r, err := store.OpenSealedReader(cfg.DBPath)
	if err != nil {
		return fail(err)
	}
	defer r.Close()
	// An untagged cluster-secret copy the server key does not open is a
	// failure, unless AWS KMS is configured: its rows carry no tag either
	// (secrets.Router).
	untaggedMayBeKMS := cfg.SecretAWSkmsKeyID != "" || secrets.NormalizeProviderName(cfg.SecretProvider) == secrets.ProviderAWSKMS
	counts, err := sealedCheck(context.Background(), r, c, untaggedMayBeKMS)
	if err != nil {
		return fail(err)
	}
	lines := []string{"custody=" + custody}
	result, code := "ok", 0
	for kind, n := range counts {
		lines = append(lines, fmt.Sprintf("sealed.%s.opened=%d", kind, n.opened), fmt.Sprintf("sealed.%s.failed=%d", kind, n.failed))
		if kind == "cluster_secrets" {
			lines = append(lines, fmt.Sprintf("sealed.%s.not_checked=%d", kind, n.notChecked))
		}
		if n.failed > 0 {
			result, code = "failed", 1
		}
	}
	printSorted(out, append(lines, "result="+result))
	return rep.finish(code, name, stderr)
}

// sealedCheckCipher reads the server key as sandboxd does when it starts
// (pkg/daemon openServerKey), without its one write: sandboxd makes a key
// when it finds none, and this command reports key=missing instead. The
// key file's bytes are handed over as the environment's key would be, so
// no path reaches the code that would make one. c is nil with no error
// when the key is not this command's to read.
func sealedCheckCipher(cfg config.Config) (c *secrets.Cipher, custody, key string, err error) {
	exists := func(p string) bool {
		_, err := os.Stat(p)
		return p != "" && err == nil
	}
	if cfg.CredentialKeyCustody == secrets.CustodyWrapped {
		return nil, secrets.CustodyWrapped, "", nil
	}
	plain, haveKey := cfg.CredentialEncryptionKey, cfg.CredentialEncryptionKey != ""
	if !haveKey && cfg.CredentialEncryptionKeyPath != "" {
		raw, rerr := os.ReadFile(cfg.CredentialEncryptionKeyPath)
		switch {
		case rerr == nil:
			plain, haveKey = string(raw), true
		case !errors.Is(rerr, fs.ErrNotExist):
			return nil, "file", "unusable", rerr
		}
	}
	ring := exists(cfg.KeyRingPath())
	if !haveKey && !ring {
		if exists(cfg.CredentialKeyWrappedPath) {
			// The only key is the wrapped one: sandboxd would refuse
			// custody=file here, and the key store opens it.
			return nil, secrets.CustodyWrapped, "", nil
		}
		return nil, "file", "missing", nil
	}
	// PlaintextPath stays empty: the key file's bytes are in plain, and an
	// empty path is what keeps the key code from making a file.
	in := secrets.CustodyInputs{
		Custody:         cfg.CredentialKeyCustody,
		PlaintextEnvSet: plain != "",
		RingFileExists:  ring,
		RingPath:        cfg.KeyRingPath(),
	}
	c, err = secrets.OpenServerKey(context.Background(), in, plain, nil, "", "")
	if err != nil {
		return nil, "file", "unusable", err
	}
	return c, "file", "", nil
}

// sealedCheck opens every sealed value r holds with c and counts them by
// kind. Each plaintext is dropped as soon as it opens.
func sealedCheck(ctx context.Context, r *store.SealedReader, c *secrets.Cipher, untaggedMayBeKMS bool) (map[string]sealedCount, error) {
	counts := map[string]sealedCount{}
	for _, col := range store.SealedColumns {
		var n sealedCount
		after := ""
		for {
			rows, err := r.ListSealedRows(ctx, col, after, sealedPage)
			if err != nil {
				return nil, err
			}
			for _, row := range rows {
				plain, _, err := c.OpenWithKeyID(row.Sealed, row.AAD)
				clear(plain)
				if err != nil {
					n.failed++
				} else {
					n.opened++
				}
			}
			if len(rows) < sealedPage {
				break
			}
			after = rows[len(rows)-1].SandboxID
		}
		counts[col.String()] = n
	}
	var n sealedCount
	after := ""
	for {
		rows, err := r.ListClusterSecretsBatch(ctx, after, sealedPage)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if len(row.SealedPayload) == 0 {
				// The store never writes an empty copy (PutClusterSecret
				// refuses one): this row lost its value.
				n.failed++
				continue
			}
			err := secrets.CheckLocalEnvelope(row.SealedPayload, c)
			switch {
			case err == nil:
				n.opened++
			case errors.Is(err, secrets.ErrNotLocalRow), untaggedMayBeKMS:
				n.notChecked++
			default:
				n.failed++
			}
		}
		if len(rows) < sealedPage {
			break
		}
		after = rows[len(rows)-1].Ref
	}
	counts["cluster_secrets"] = n
	return counts, nil
}

func printSorted(w io.Writer, lines []string) {
	slices.Sort(lines)
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
}
