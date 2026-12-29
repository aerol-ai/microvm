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
	// Took is in whole seconds.
	Took int64 `json:"took_seconds"`
}

// ErrUsage is a push that cannot start: a missing or bad option.
var ErrUsage = errors.New("usage")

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
	var why []string
	for _, s := range o.Servers {
		resp, err := ask(ctx, o, s)
		if err != nil {
			fmt.Fprintf(o.Log, "%s: %v\n", s.Node, err)
			why = append(why, s.Node+": "+err.Error())
			continue
		}
		res, err := store(ctx, o, s, resp)
		resp.Body.Close()
		return res, err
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
			if err := checkHeaders(resp, s.Node); err != nil {
				resp.Body.Close()
				return nil, err
			}
			return resp, nil
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		last = fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			// Busy, another node, not a server, down: the next server may
			// answer; another token here would not change that.
			return nil, last
		}
		fmt.Fprintf(o.Log, "%s: token %d of %d refused (%s)\n", s.Node, i+1, len(o.Tokens), resp.Status)
	}
	return nil, last
}

func checkHeaders(resp *http.Response, node string) error {
	if sum := resp.Header.Get(backupwire.HeaderSHA256); !backupwire.ValidSHA256(sum) {
		return fmt.Errorf("the answer has no SHA-256 (%s: %q)", backupwire.HeaderSHA256, sum)
	}
	if got := resp.Header.Get(backupwire.HeaderNode); got != node {
		return fmt.Errorf("node %q answered for %q", got, node)
	}
	return nil
}

// store streams resp's archive of s into the bucket.
func store(ctx context.Context, o Options, s Server, resp *http.Response) (Result, error) {
	start := o.Now()
	res := Result{Node: s.Node, Bucket: o.Bucket, SHA256: resp.Header.Get(backupwire.HeaderSHA256)}
	res.RaftIndex, _ = strconv.ParseUint(resp.Header.Get(backupwire.HeaderRaftIndex), 10, 64)
	res.RaftTerm, _ = strconv.ParseUint(resp.Header.Get(backupwire.HeaderRaftTerm), 10, 64)
	key, err := backupwire.S3Key(o.Namespace, s.Node, start)
	if err != nil {
		return res, err
	}
	res.Key = key
	meta := map[string]string{
		backupwire.S3MetaSHA256:    res.SHA256,
		backupwire.S3MetaNode:      s.Node,
		backupwire.S3MetaRaftIndex: strconv.FormatUint(res.RaftIndex, 10),
		backupwire.S3MetaRaftTerm:  strconv.FormatUint(res.RaftTerm, 10),
	}
	res.Bytes, res.Parts, err = upload(ctx, o, key, meta, resp.Body, resp.ContentLength, res.SHA256)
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
func upload(ctx context.Context, o Options, key string, meta map[string]string, body io.Reader, size int64, want string) (n int64, parts int, err error) {
	created, err := o.S3.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:               aws.String(o.Bucket),
		Key:                  aws.String(key),
		ContentType:          aws.String(backupwire.ContentType),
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
	}); err != nil {
		return n, len(done), fmt.Errorf("complete the upload: %w", err)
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
