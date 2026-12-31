// Package backuppush is the operator's scheduled backup (gap row R5): it
// takes an online backup from a running server over the API
// (pkg/backupwire) and streams it into the cell's prefix of the region's
// backup bucket.
//
// The archive holds the server's keys, so it never touches a disk: it goes
// from the HTTP answer into S3 parts held in memory one at a time, so the
// job needs no volume, and its memory is one part. Each part carries its
// own SHA-256, which S3 checks. The upload is completed only after the
// whole archive's SHA-256 is the one the server sent; on any failure it is
// aborted, so the bucket keeps neither a bad backup nor stray parts. Every
// object is put with SSE-KMS and the key id set explicitly: the bucket
// refuses any other key.
//
// It never deletes. The writer's role has no delete right, so a stolen job
// cannot erase the history; the bucket's lifecycle rule ends a backup after
// its days, and ends an upload left incomplete by a crash.
package backuppush

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// S3API is the part of the S3 client a push uses.
type S3API interface {
	CreateMultipartUpload(ctx context.Context, in *s3.CreateMultipartUploadInput, optFns ...func(*s3.Options)) (*s3.CreateMultipartUploadOutput, error)
	UploadPart(ctx context.Context, in *s3.UploadPartInput, optFns ...func(*s3.Options)) (*s3.UploadPartOutput, error)
	CompleteMultipartUpload(ctx context.Context, in *s3.CompleteMultipartUploadInput, optFns ...func(*s3.Options)) (*s3.CompleteMultipartUploadOutput, error)
	AbortMultipartUpload(ctx context.Context, in *s3.AbortMultipartUploadInput, optFns ...func(*s3.Options)) (*s3.AbortMultipartUploadOutput, error)
	GetObjectAttributes(ctx context.Context, in *s3.GetObjectAttributesInput, optFns ...func(*s3.Options)) (*s3.GetObjectAttributesOutput, error)
}

// Server is one server to ask for the backup.
type Server struct {
	// Node is its node id: the backup route answers only for itself.
	Node string
	// URL is its API, as http://<pod>.<servers Service>:21212.
	URL string
}

const (
	// DefaultPartSize is what the job holds in memory: 16 MiB parts fit
	// a 156 GiB archive in S3's 10,000 parts.
	DefaultPartSize = 16 << 20
	// MinPartSize is S3's floor for every part but the last.
	MinPartSize = 5 << 20
	// abortTimeout bounds the abort, which runs even after ctx ended.
	abortTimeout = time.Minute
)

// maxParts is S3's ceiling for one upload; a var so a test can lower it.
var maxParts = 10000

// Options is one push.
type Options struct {
	// Servers are asked in order; the first that sends a backup is the
	// one stored. Any server will do: each backs itself up.
	Servers []Server
	// Tokens are tried in order on each server: a refused one is followed
	// by the next (the operator's own token, then the admin token).
	Tokens []string
	// Namespace is the cell's namespace, which names its prefix
	// (backupwire.S3CellPrefix).
	Namespace string
	Bucket    string
	// KMSKeyID is the region's backup key, set on every put.
	KMSKeyID string
	// RequireFormat, when set, is the only archive format this cell may
	// store (backupwire.FormatEncrypted when its spec names recipients). A
	// server that sends another is refused: a plain backup of a cell that
	// asked for encrypted ones is never uploaded.
	RequireFormat string
	// ExpectRecipients, when set, is the recipients a server must name in
	// HeaderRecipients, as backupwire.DescribeRecipients gives them from
	// the cell's spec (never from the file the server reads). A server
	// that names others, from a changed or stale recipients file, is
	// refused, and nothing encrypted for an unexpected key is uploaded.
	ExpectRecipients string
	// PartSize is the memory one part takes; DefaultPartSize when zero.
	PartSize int64

	HTTP *http.Client
	S3   S3API
	// Now names the object; time.Now when nil.
	Now func() time.Time
	// Log gets one line per step; io.Discard when nil.
	Log io.Writer
}

// Result is a stored backup. It is the job's termination message, which
// the operator reads into the cell's status.
type Result struct {
	Node      string `json:"node"`
	Bucket    string `json:"bucket"`
	Key       string `json:"key"`
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	Parts     int    `json:"parts"`
	RaftIndex uint64 `json:"raft_index"`
	RaftTerm  uint64 `json:"raft_term"`
	// Format and Recipients are the archive's: backupwire.FormatEncrypted
	// and the server's HeaderRecipients when it encrypted the backup.
	Format     string `json:"format"`
	Recipients string `json:"recipients,omitempty"`
	// Took is in whole seconds.
	Took int64 `json:"took_seconds"`
}

// ErrUsage is a push that cannot start: a missing or bad option.
var ErrUsage = errors.New("usage")

// ErrNotSupported: every server asked answered 404 or 405 to the backup
// route. They run a release from before online backup, whose router has
// no such path. That is no failed backup: the first run after the
// servers' upgrade takes one. A 404 from some servers and another
// answer from the rest is a failure as usual.
var ErrNotSupported = errors.New("no server has the backup route yet")

// NotSupportedError is ErrNotSupported, with the servers that answered so.
type NotSupportedError struct {
	Servers []string
	Detail  string
}

func (e *NotSupportedError) Error() string {
	return fmt.Sprintf("%v: %s answered 404 or 405 to the backup route, so they run a release without online backup; upgrade them (%s)", ErrNotSupported, strings.Join(e.Servers, ", "), e.Detail)
}

func (e *NotSupportedError) Unwrap() error { return ErrNotSupported }

// errNoRoute is a server that answered 404 or 405 to the backup route.
var errNoRoute = errors.New("no backup route")

// kmsKeyARN is a KMS key's ARN. The bucket's policy compares the key a
// put names with the region key's ARN, and S3 reports a stored object's
// key by its ARN, so a key id or an alias would be refused there, after
// the server had made the backup.
var kmsKeyARN = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$`)

func (o *Options) check() error {
	switch {
	case len(o.Servers) == 0:
		return fmt.Errorf("%w: no server to ask", ErrUsage)
	case len(o.Tokens) == 0:
		return fmt.Errorf("%w: no API token", ErrUsage)
	case o.Bucket == "":
		return fmt.Errorf("%w: no bucket", ErrUsage)
	case o.KMSKeyID == "":
		// Never the bucket's default key: the bucket refuses a put that
		// does not name the region's key.
		return fmt.Errorf("%w: no KMS key id", ErrUsage)
	case !kmsKeyARN.MatchString(o.KMSKeyID):
		return fmt.Errorf("%w: the KMS key %q is not a key ARN (arn:aws:kms:<region>:<account>:key/<id>)", ErrUsage, o.KMSKeyID)
	case o.RequireFormat != "" && o.RequireFormat != backupwire.FormatPlain && o.RequireFormat != backupwire.FormatEncrypted:
		return fmt.Errorf("%w: --require-format %q is neither %s nor %s", ErrUsage, o.RequireFormat, backupwire.FormatPlain, backupwire.FormatEncrypted)
	case o.PartSize != 0 && o.PartSize < MinPartSize:
		return fmt.Errorf("%w: a part is at least %d bytes", ErrUsage, MinPartSize)
	case o.S3 == nil:
		return fmt.Errorf("%w: no S3 client", ErrUsage)
	}
	if _, err := backupwire.S3CellPrefix(o.Namespace); err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	for _, s := range o.Servers {
		if _, err := backupwire.S3Key(o.Namespace, s.Node, time.Time{}); err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		if !strings.HasPrefix(s.URL, "http://") && !strings.HasPrefix(s.URL, "https://") {
			return fmt.Errorf("%w: server %s: %q is not an http(s) address", ErrUsage, s.Node, s.URL)
		}
	}
	return nil
}

// Push takes one backup and stores it. It fails when no server sent one,
// or when the one sent could not be stored whole.
func Push(ctx context.Context, o Options) (Result, error) {
	if err := o.check(); err != nil {
		return Result{}, err
	}
	if o.PartSize == 0 {
		o.PartSize = DefaultPartSize
	}
	if o.HTTP == nil {
		o.HTTP = &http.Client{}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	var why, noRoute []string
	for _, s := range o.Servers {
		resp, err := ask(ctx, o, s)
		if err != nil {
			fmt.Fprintf(o.Log, "%s: %v\n", s.Node, err)
			why = append(why, s.Node+": "+err.Error())
			if errors.Is(err, errNoRoute) {
				noRoute = append(noRoute, s.Node)
			}
			continue
		}
		res, err := store(ctx, o, s, resp)
		resp.Body.Close()
		return res, err
	}
	if len(noRoute) == len(o.Servers) {
		return Result{}, &NotSupportedError{Servers: noRoute, Detail: strings.Join(why, "; ")}
	}
	return Result{}, fmt.Errorf("no server sent a backup (%s)", strings.Join(why, "; "))
}

// ask posts to s's backup route with each token in turn, and returns a 200
// answer whose headers name an archive of s.
func ask(ctx context.Context, o Options, s Server) (*http.Response, error) {
	var last error
	for i, tok := range o.Tokens {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.URL, "/")+backupwire.Path(s.Node), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := o.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusOK {
			if err := checkHeaders(resp, s.Node, o); err != nil {
				resp.Body.Close()
				return nil, err
			}
			return resp, nil
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		last = fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			// No such route, whoever asks: an older release's router
			// answers before any token is read. The route itself never
			// answers 404.
			return nil, fmt.Errorf("%w: %w", errNoRoute, last)
		}
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			// Busy, another node, not a server, down: the next server may
			// answer; another token here would not change that.
			return nil, last
		}
		fmt.Fprintf(o.Log, "%s: token %d of %d refused (%s)\n", s.Node, i+1, len(o.Tokens), resp.Status)
	}
	return nil, last
}

func checkHeaders(resp *http.Response, node string, o Options) error {
	if sum := resp.Header.Get(backupwire.HeaderSHA256); !backupwire.ValidSHA256(sum) {
		return fmt.Errorf("the answer has no SHA-256 (%s: %q)", backupwire.HeaderSHA256, sum)
	}
	if got := resp.Header.Get(backupwire.HeaderNode); got != node {
		return fmt.Errorf("node %q answered for %q", got, node)
	}
	format := backupwire.FormatOf(resp.Header)
	if o.RequireFormat != "" && format != o.RequireFormat {
		return fmt.Errorf("%w: node %s sent a %s backup, and this cell's backups are %s: its recipients file is missing or not read yet", ErrRefusedBackup, node, format, o.RequireFormat)
	}
	if got := resp.Header.Get(backupwire.HeaderRecipients); o.ExpectRecipients != "" && !sameRecipients(got, o.ExpectRecipients) {
		return fmt.Errorf("%w: node %s encrypted the backup for %q, and the cell's spec names %q: its recipients file was changed, or is not the spec's yet", ErrRefusedBackup, node, got, o.ExpectRecipients)
	}
	return nil
}

// ErrRefusedBackup is a backup the job will not store: not the format, or
// not for the recipients, the cell's spec names.
var ErrRefusedBackup = errors.New("refused the backup")

// sameRecipients compares two name=ID lists as sets: the order of the
// entries is the file's, and does not matter.
func sameRecipients(a, b string) bool {
	split := func(s string) []string {
		parts := strings.Split(s, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		slices.Sort(parts)
		return parts
	}
	return slices.Equal(split(a), split(b))
}

// store streams resp's archive of s into the bucket.
func store(ctx context.Context, o Options, s Server, resp *http.Response) (Result, error) {
	start := o.Now()
	res := Result{Node: s.Node, Bucket: o.Bucket, SHA256: resp.Header.Get(backupwire.HeaderSHA256)}
	res.RaftIndex, _ = strconv.ParseUint(resp.Header.Get(backupwire.HeaderRaftIndex), 10, 64)
	res.RaftTerm, _ = strconv.ParseUint(resp.Header.Get(backupwire.HeaderRaftTerm), 10, 64)
	format := backupwire.FormatOf(resp.Header)
	res.Format, res.Recipients = format, resp.Header.Get(backupwire.HeaderRecipients)
	key, err := backupwire.S3KeyFor(o.Namespace, s.Node, start, format)
	if err != nil {
		return res, err
	}
	res.Key = key
	meta := map[string]string{
		backupwire.S3MetaSHA256:    res.SHA256,
		backupwire.S3MetaNode:      s.Node,
		backupwire.S3MetaRaftIndex: strconv.FormatUint(res.RaftIndex, 10),
		backupwire.S3MetaRaftTerm:  strconv.FormatUint(res.RaftTerm, 10),
		backupwire.S3MetaFormat:    format,
	}
	contentType := backupwire.ContentType
	if format == backupwire.FormatEncrypted {
		meta[backupwire.S3MetaRecipients] = res.Recipients
		contentType = backupwire.ContentTypeEncrypted
	}
	res.Bytes, res.Parts, err = upload(ctx, o, key, contentType, meta, resp.Body, resp.ContentLength, res.SHA256)
	if err != nil {
		return res, fmt.Errorf("store the backup of %s as s3://%s/%s: %w", s.Node, o.Bucket, key, err)
	}
	res.Took = int64(o.Now().Sub(start) / time.Second)
	fmt.Fprintf(o.Log, "%s: stored s3://%s/%s, %d bytes in %d parts, sha256 %s\n", s.Node, o.Bucket, key, res.Bytes, res.Parts, res.SHA256)
	return res, nil
}

// upload is one multipart upload of body. It completes the upload only
// when body ended with want's bytes (and size, when size >= 0), and aborts
// it on every other way out.
func upload(ctx context.Context, o Options, key, contentType string, meta map[string]string, body io.Reader, size int64, want string) (n int64, parts int, err error) {
	created, err := o.S3.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:               aws.String(o.Bucket),
		Key:                  aws.String(key),
		ContentType:          aws.String(contentType),
		ServerSideEncryption: types.ServerSideEncryptionAwsKms,
		SSEKMSKeyId:          aws.String(o.KMSKeyID),
		ChecksumAlgorithm:    types.ChecksumAlgorithmSha256,
		Metadata:             meta,
	})
	if err != nil {
		return 0, 0, fmt.Errorf("start the upload: %w", err)
	}
	id := aws.ToString(created.UploadId)
	if id == "" {
		return 0, 0, errors.New("start the upload: S3 sent no upload id")
	}
	completed := false
	defer func() {
		if completed {
			return
		}
		// ctx may be what ended the push; the abort still runs.
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abortTimeout)
		defer cancel()
		if _, aerr := o.S3.AbortMultipartUpload(actx, &s3.AbortMultipartUploadInput{
			Bucket: aws.String(o.Bucket), Key: aws.String(key), UploadId: aws.String(id),
		}); aerr != nil {
			err = errors.Join(err, fmt.Errorf("abort the upload %s (the bucket's lifecycle rule ends it): %w", id, aerr))
			return
		}
		fmt.Fprintf(o.Log, "aborted the upload of %s\n", key)
	}()
	whole := sha256.New()
	buf := make([]byte, o.PartSize)
	var done []types.CompletedPart
	for {
		k, rerr := io.ReadFull(body, buf)
		if k > 0 {
			if len(done) == maxParts {
				return n, len(done), fmt.Errorf("the archive is over %d parts of %d bytes", maxParts, o.PartSize)
			}
			chunk := buf[:k]
			whole.Write(chunk)
			ps := sha256.Sum256(chunk)
			sum := base64.StdEncoding.EncodeToString(ps[:])
			num := int32(len(done) + 1)
			up, err := o.S3.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:         aws.String(o.Bucket),
				Key:            aws.String(key),
				UploadId:       aws.String(id),
				PartNumber:     aws.Int32(num),
				Body:           bytes.NewReader(chunk),
				ContentLength:  aws.Int64(int64(k)),
				ChecksumSHA256: aws.String(sum),
			})
			if err != nil {
				return n, len(done), fmt.Errorf("upload part %d: %w", num, err)
			}
			done = append(done, types.CompletedPart{ETag: up.ETag, PartNumber: aws.Int32(num), ChecksumSHA256: aws.String(sum)})
			n += int64(k)
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			// The end, or a body cut short: the size and SHA-256 checks
			// below tell them apart.
			break
		}
		if rerr != nil {
			return n, len(done), fmt.Errorf("read the archive: %w", rerr)
		}
	}
	if n == 0 {
		return 0, 0, errors.New("the server sent an empty archive")
	}
	if size >= 0 && n != size {
		return n, len(done), fmt.Errorf("got %d of the archive's %d bytes", n, size)
	}
	if got := hex.EncodeToString(whole.Sum(nil)); got != want {
		return n, len(done), fmt.Errorf("the archive's SHA-256 is %s, the server sent %s", got, want)
	}
	if _, err := o.S3.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          aws.String(o.Bucket),
		Key:             aws.String(key),
		UploadId:        aws.String(id),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: done},
		// Never over an object: the key is this run's own.
		IfNoneMatch: aws.String("*"),
	}); err != nil {
		// S3 may have made the object and lost the answer: the SDK's
		// retry of a complete that went through then gets 412 or
		// NoSuchUpload. The key is this run's own, so an object there
		// with this size and these parts' checksum is this upload.
		if herr := stored(ctx, o, key, n, want, done); herr != nil {
			return n, len(done), fmt.Errorf("complete the upload: %w (and %v)", err, herr)
		}
		fmt.Fprintf(o.Log, "the upload's complete answered %v, but s3://%s/%s is there whole\n", err, o.Bucket, key)
	}
	completed = true
	return n, len(done), nil
}

// ReadTokens reads the token files that exist and are not empty, in order.
// The job mounts both of the operator's Secrets as optional: a cell has
// the operator's own token only while its servers are host-scoped.
func ReadTokens(paths []string) ([]string, error) {
	var toks []string
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if tok := strings.TrimSpace(string(b)); tok != "" {
			toks = append(toks, tok)
		}
	}
	return toks, nil
}

// stored checks, after a complete that answered an error, that the object
// is there all the same and is this upload: its size, and its SHA-256
// checksum. For a multipart upload S3 keeps a composite checksum, the
// SHA-256 of the parts' SHA-256s (compositeSHA256), so it is worked out
// here from the parts this upload sent. The key is this run's own and
// the complete never writes over an object, so a match is this upload.
//
// GetObjectAttributes reads no object data. S3 still asks for
// s3:GetObject as well as s3:GetObjectAttributes on the key (its API
// reference, under GetObjectAttributes, Permissions). Without them the
// push fails as it would without this check. It runs even after ctx
// ended, as the abort does.
func stored(ctx context.Context, o Options, key string, size int64, want string, parts []types.CompletedPart) error {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abortTimeout)
	defer cancel()
	attrs, err := o.S3.GetObjectAttributes(actx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(o.Bucket),
		Key:    aws.String(key),
		ObjectAttributes: []types.ObjectAttributes{
			types.ObjectAttributesObjectSize, types.ObjectAttributesChecksum, types.ObjectAttributesObjectParts,
		},
		// Only the count is read; the list of parts is not needed.
		MaxParts: aws.Int32(1),
	})
	if err != nil {
		return fmt.Errorf("the object is not there to check: %w", err)
	}
	composite, err := compositeSHA256(parts)
	if err != nil {
		return err
	}
	var got string
	if attrs.Checksum != nil {
		got = aws.ToString(attrs.Checksum.ChecksumSHA256)
	}
	switch {
	case aws.ToInt64(attrs.ObjectSize) != size:
		return fmt.Errorf("the object there has %d bytes, not %d", aws.ToInt64(attrs.ObjectSize), size)
	case !sameSHA256(got, composite, len(parts), want):
		return fmt.Errorf("the object there has SHA-256 checksum %q, not this upload's %s-%d", got, composite, len(parts))
	case attrs.ObjectParts != nil && aws.ToInt32(attrs.ObjectParts.TotalPartsCount) != int32(len(parts)):
		return fmt.Errorf("the object there has %d parts, not %d", aws.ToInt32(attrs.ObjectParts.TotalPartsCount), len(parts))
	}
	return nil
}

// compositeSHA256 is S3's checksum of a multipart upload made with
// SHA-256 part checksums: the SHA-256 of the parts' raw SHA-256s, in
// part order, in base64.
func compositeSHA256(parts []types.CompletedPart) (string, error) {
	h := sha256.New()
	for _, p := range parts {
		sum, err := base64.StdEncoding.DecodeString(aws.ToString(p.ChecksumSHA256))
		if err != nil || len(sum) != sha256.Size {
			return "", fmt.Errorf("part %d has no SHA-256 checksum to check against", aws.ToInt32(p.PartNumber))
		}
		h.Write(sum)
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

// sameSHA256 tells whether the checksum S3 has for the object is this
// upload's: the composite one, as S3 shows it with or without the "-N"
// part count, or the whole archive's SHA-256 (wantHex), should S3 ever
// keep a full-object checksum.
func sameSHA256(got, composite string, parts int, wantHex string) bool {
	if got == "" {
		return false
	}
	if got == composite || got == fmt.Sprintf("%s-%d", composite, parts) {
		return true
	}
	whole, err := hex.DecodeString(wantHex)
	return err == nil && got == base64.StdEncoding.EncodeToString(whole)
}
