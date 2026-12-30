package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/backuppush"
)

// `sandboxd backup-push` is the operator's scheduled backup job (gap row
// R5): the operator's CronJob runs it from sandboxd's own image, as it
// runs `sandboxd key rewrap`, so the job needs no image of its own. It
// asks a server for an online backup and streams it into the region's
// bucket; the work lives in internal/backuppush.
const backupPushSubcommand = "backup-push"

const backupPushUsage = `usage: sandboxd backup-push --server <node>=<url> [--server ...] --token-file <path> [--token-file ...]
                            --namespace <ns> --bucket <name> --region <region> --kms-key-id <key ARN>
                            [--part-size-mib <n>] [--timeout <d>] [--result <file>]
                            [--s3-endpoint <https url>] [--s3-path-style]
                            [--require-format tar.gz+age] [--expect-recipients <list>]

Asks the first server that answers for an online backup (POST
/v1/cluster/nodes/{id}/backup) and streams it into
s3://<bucket>/cells/<ns>/<time>-<node>.tar.gz with SSE-KMS under the given
key. Nothing is written to disk: the archive goes to S3 one part at a time,
held in memory. The upload is completed only when the archive's SHA-256 is
the one the server sent; on any failure it is aborted. The S3 credentials
come only from EKS Pod Identity (AWS_CONTAINER_CREDENTIALS_FULL_URI and
AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE); a static key is refused. It never
deletes: the bucket's lifecycle rule ends old backups.

  --server <node>=<url>   a server to ask, in order (its node id and API address)
  --token-file <path>     an API token to call with, tried in order; a missing
                          or empty file is skipped
  --namespace <ns>        the cell's namespace, which names its prefix
  --bucket, --region      the region's backup bucket
  --kms-key-id <arn>      the region's backup key, by its ARN
                          (arn:aws:kms:<region>:<account>:key/<id>), in --region;
                          required: no default key, no alias
  --part-size-mib <n>     the memory one part takes (default 16, at least 5)
  --timeout <d>           the most the whole push takes (default 30m)
  --result <file>         also write the result as JSON there (the Job's
                          termination message), on every exit but --help:
                          {"error":...} when nothing was stored
  --s3-endpoint <url>     an S3 VPC endpoint (https)
  --s3-path-style         put the bucket in the path
  --require-format <f>    store only an archive of this format (tar.gz+age): a
                          server that sends another is refused
  --expect-recipients <l> the name=ID list a server must name in
                          X-Aerolvm-Backup-Recipients, from the cell's spec;
                          a server that names others is refused, and nothing
                          encrypted for another key is stored. An encrypted
                          backup's object ends in .age, and its metadata has
                          format and recipients

Exit status: 0 on success, 1 when the push failed, 2 for a usage error,
3 when every server answered 404 or 405 to the backup route: they run a
release from before online backup. Then --result holds
{"error":...,"not_supported":true,"servers":[...]}, and a run after the
servers' upgrade stores a backup.
`

// serverFlags is the repeated --server <node>=<url>.
type serverFlags []backuppush.Server

func (s *serverFlags) String() string { return fmt.Sprint(*s) }

func (s *serverFlags) Set(v string) error {
	node, u, ok := strings.Cut(v, "=")
	if !ok || node == "" || u == "" {
		return fmt.Errorf("--server %q is not <node>=<url>", v)
	}
	*s = append(*s, backuppush.Server{Node: node, URL: u})
	return nil
}

// stringsFlag is a repeated string flag.
type stringsFlag []string

func (s *stringsFlag) String() string { return strings.Join(*s, ",") }

func (s *stringsFlag) Set(v string) error { *s = append(*s, v); return nil }

// backupPushS3 builds the bucket's client; tests point it at a fake store.
var backupPushS3 = func(cfg backuppush.S3Config) (backuppush.S3API, error) {
	uri, tok, err := backuppush.PodIdentityEndpoint(os.Getenv)
	if err != nil {
		return nil, err
	}
	return backuppush.NewS3(cfg, uri, tok)
}

func runBackupPushCLI(args []string, stdout, stderr io.Writer) int {
	var (
		servers    serverFlags
		tokenFiles stringsFlag
		o          backuppush.Options
		cfg        backuppush.S3Config
		partMiB    int64
		timeout    time.Duration
		resultPath string
	)
	// A panic writes the result too, then goes on as a panic: the operator
	// reads why a run failed from the result, not from a log tail it would
	// read as an image with no backup-push. First, so a panic anywhere
	// below is caught; before the parse sets --result, the path is found in
	// the raw arguments. Only the value's type goes in: the result becomes
	// the Job's termination message and the AerolCluster's status, and a
	// panic's text may hold anything. The value and the stack go to the
	// log with the panic.
	defer func() {
		if r := recover(); r != nil {
			path := resultPath
			if path == "" {
				path = resultArg(args)
			}
			writeBackupPushResult(path, backupPushFailure{Error: fmt.Sprintf("panic: %T (the job's log has its value and stack)", r)}, stderr)
			panic(r)
		}
	}()
	// The signal context next: a SIGTERM (the Job deleted, or past its
	// deadline) during the parse, the token read or the S3 set-up is then
	// caught, not the process's end, and the run still writes its result.
	ctx, cancel := upgradeSignalContext()
	defer cancel()
	fs := opsFlags("sandboxd " + backupPushSubcommand)
	fs.Var(&servers, "server", "")
	fs.Var(&tokenFiles, "token-file", "")
	fs.StringVar(&o.Namespace, "namespace", "", "")
	fs.StringVar(&o.Bucket, "bucket", "", "")
	fs.StringVar(&cfg.Region, "region", "", "")
	fs.StringVar(&o.KMSKeyID, "kms-key-id", "", "")
	fs.StringVar(&o.RequireFormat, "require-format", "", "")
	fs.StringVar(&o.ExpectRecipients, "expect-recipients", "", "")
	fs.Int64Var(&partMiB, "part-size-mib", backuppush.DefaultPartSize>>20, "")
	fs.DurationVar(&timeout, "timeout", 30*time.Minute, "")
	fs.StringVar(&resultPath, "result", "", "")
	fs.StringVar(&cfg.Endpoint, "s3-endpoint", "", "")
	fs.BoolVar(&cfg.PathStyle, "s3-path-style", false, "")
	// Every way out but --help writes --result. The operator reads why a
	// run failed from it; with none, all it has is the log's tail, which
	// it cannot tell from an image without backup-push.
	var parseErr bytes.Buffer
	if code, ok := parseOps(fs, args, backupPushUsage, stdout, io.MultiWriter(stderr, &parseErr)); !ok {
		if code != 0 {
			// The parse stops at the first bad flag, which may come before
			// --result (the operator passes it last), so it is looked for
			// in args.
			if resultPath == "" {
				resultPath = resultArg(args)
			}
			msg, _, _ := strings.Cut(parseErr.String(), "\n")
			writeBackupPushResult(resultPath, backupPushFailure{Error: "usage: " + strings.TrimPrefix(msg, fs.Name()+": ")}, stderr)
		}
		return code
	}
	name := fs.Name()
	fail := func(code int, msg string) int {
		writeBackupPushResult(resultPath, backupPushFailure{Error: msg}, stderr)
		return code
	}
	usage := func(msg string) int {
		fmt.Fprintf(stderr, "%s: %s\n%s", name, msg, backupPushUsage)
		return fail(2, "usage: "+msg)
	}
	switch {
	case len(tokenFiles) == 0:
		return usage("--token-file is required")
	case cfg.Region == "":
		return usage("--region is required")
	case timeout <= 0:
		return usage("--timeout must be more than zero")
	case partMiB <= 0 || partMiB > 1<<10:
		return usage("--part-size-mib must be from 5 to 1024")
	case kmsKeyRegion(o.KMSKeyID) != "" && kmsKeyRegion(o.KMSKeyID) != cfg.Region:
		// S3 takes a KMS key only from the bucket's own region.
		return usage(fmt.Sprintf("--kms-key-id is a key in %s, not in --region %s", kmsKeyRegion(o.KMSKeyID), cfg.Region))
	}
	toks, err := backuppush.ReadTokens(tokenFiles)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return fail(1, err.Error())
	}
	o.Servers, o.Tokens, o.PartSize, o.Log = servers, toks, partMiB<<20, stderr
	if o.S3, err = backupPushS3(cfg); err != nil {
		if errors.Is(err, backuppush.ErrUsage) {
			return usage(err.Error())
		}
		// No Pod Identity association, most often: the first run of a
		// new cell.
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return fail(1, err.Error())
	}
	if ctx.Err() != nil {
		// Stopped before the push began: nothing is in the bucket.
		msg := "stopped before the push: " + context.Cause(ctx).Error()
		fmt.Fprintf(stderr, "%s: %s\n", name, msg)
		return fail(1, msg)
	}
	// The one limit on the whole push: the calls to the server and to S3
	// are all made with ctx, so a server that stalls mid-archive ends here,
	// and the upload is aborted. Only the abort runs past it.
	ctx, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	res, err := backuppush.Push(ctx, o)
	if err != nil {
		if errors.Is(err, backuppush.ErrUsage) {
			return usage(err.Error())
		}
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		fail, code := backupPushFailure{Error: err.Error()}, 1
		var ns *backuppush.NotSupportedError
		if errors.As(err, &ns) {
			fail.NotSupported, fail.Servers, code = true, ns.Servers, 3
		}
		writeBackupPushResult(resultPath, fail, stderr)
		return code
	}
	out, _ := json.Marshal(res)
	fmt.Fprintf(stdout, "%s\n", out)
	writeBackupPushResult(resultPath, res, stderr)
	return 0
}

// writeBackupPushResult writes v as JSON to path, when one is given. A
// failure here only loses the status line; the backup itself stands.
func writeBackupPushResult(path string, v any, stderr io.Writer) {
	if path == "" {
		return
	}
	b, _ := json.Marshal(v)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		fmt.Fprintf(stderr, "sandboxd %s: write the result: %v\n", backupPushSubcommand, err)
	}
}

// backupPushFailure is the result of a push that stored nothing.
type backupPushFailure struct {
	Error string `json:"error"`
	// NotSupported: every server answered 404 or 405 to the backup route
	// (backuppush.ErrNotSupported), and Servers are they.
	NotSupported bool     `json:"not_supported,omitempty"`
	Servers      []string `json:"servers,omitempty"`
}

// resultArg is the --result value in args, "" when there is none: for an
// args list that did not parse.
func resultArg(args []string) string {
	for i, a := range args {
		if a == "--" {
			break
		}
		for _, f := range []string{"--result", "-result"} {
			if a == f && i+1 < len(args) {
				return args[i+1]
			}
			if v, ok := strings.CutPrefix(a, f+"="); ok {
				return v
			}
		}
	}
	return ""
}

// kmsKeyRegion is the region in a KMS key ARN; "" for anything else, which
// backuppush refuses.
func kmsKeyRegion(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) < 6 || parts[0] != "arn" || parts[2] != "kms" {
		return ""
	}
	return parts[3]
}
