package auditexport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// The action-log stream (plans/managed-sandbox-plane.md Phase 4g,
// "Delivery"): a remote cell's record of Aerol's admin actions, in the
// customer's audit export next to the node batches. A node batch is keyed
// by its node and a local offset, so two gateways would export the same
// cell event under two ids. This stream is keyed by the cell's own
// sequence number instead, one object per event:
//
//	<prefix>/action-log/cell=<cell>/<seq, 20 digits>.json
//
// Every gateway of the cell may write any event; the key makes that safe.
// A second write of the same event is a no-op. A write that finds another
// event under the key is a fork (a cell put back from an older backup
// numbers its new events again): the object already there stays, and the
// new event goes under
//
//	<prefix>/action-log/cell=<cell>/forks/<history>/<seq, 20 digits>-<hash, 16>.json
//
// so a fork never loses an event (4g decision 2). The object's bytes are
// the caller's (internal/actionlogexport): one JSON object with the
// event's chain hash at its top level, "hash".
//
// s3 and file detect a fork themselves: they read the key first and write
// only when it is free (s3 also with If-None-Match, so two gateways cannot
// both write it). webhook and bus cannot read back, so a fork cannot be
// found there. They key each event by its number and its hash instead
// (ActionLogEventKey):
//
//	<prefix>/action-log/cell=<cell>/<seq, 20 digits>-<hash, 16>.json
//
// and send that as the idempotency key (webhook) or the message key
// (bus). A receiver that dedups on it drops a second copy of the same
// event, never another event under the same number: a restored cell's
// events sit next to the old ones, and nothing is deduped away.

// ActionLogObject is one event of a cell's action log, as the stream
// writes it.
type ActionLogObject struct {
	// Cell names the cell's stream; Seq is the event's place in it.
	Cell string
	Seq  uint64
	// Hash is the event's chain hash: what tells two events under one
	// key apart.
	Hash string
	// Fork is the history the event came from, set when another event
	// already stands at Seq: the object then goes to the fork key.
	Fork string
	// Body is the object: one JSON object with Hash as its "hash".
	Body []byte
}

// ActionLogPut is what a write found.
type ActionLogPut int

const (
	// ActionLogPutWritten: the object is in the export now.
	ActionLogPutWritten ActionLogPut = iota + 1
	// ActionLogPutSame: the export already held this event under the key.
	ActionLogPutSame
	// ActionLogPutOther: the export holds another event under the key, a
	// fork. Nothing was written.
	ActionLogPutOther
)

// ActionLogStream is a backend that can hold a cell's action log.
type ActionLogStream interface {
	// PutActionLog writes obj under its key, unless an object is there.
	PutActionLog(ctx context.Context, obj ActionLogObject) (ActionLogPut, error)
	// ActionLogHash reads the hash of the event the export holds at seq:
	// ok false when there is none. ErrNotImplemented from a backend that
	// cannot read back (webhook, bus, stdout).
	ActionLogHash(ctx context.Context, cell string, seq uint64) (hash string, ok bool, err error)
}

// The webhook's headers for an action-log event. HeaderActionLogFork is
// set only on a fork copy, to the history it came from.
const (
	HeaderActionLogKey  = "X-Aerol-Action-Log-Key"
	HeaderActionLogCell = "X-Aerol-Action-Log-Cell"
	HeaderActionLogSeq  = "X-Aerol-Action-Log-Seq"
	HeaderActionLogHash = "X-Aerol-Action-Log-Hash"
	HeaderActionLogFork = "X-Aerol-Action-Log-Fork"
)

// ActionLogObjectMax bounds an object: an event's bounded fields keep it
// near a few KiB, so anything far bigger is not an object this stream
// wrote. A read-back reads no more, and a gateway writes no more.
const ActionLogObjectMax = 1 << 20

// ActionLogKey is the event's key in the stream.
func ActionLogKey(prefix, cell string, seq uint64) string {
	return path.Join(prefix, "action-log", "cell="+actionLogSafe(cell), fmt.Sprintf("%020d.json", seq))
}

// ActionLogEventKey is the key of the event at seq with hash on a stream
// that cannot read back (webhook, bus): two events under one number get
// two keys, so a receiver's dedup keeps both.
func ActionLogEventKey(prefix, cell string, seq uint64, hash string) string {
	return path.Join(prefix, "action-log", "cell="+actionLogSafe(cell), fmt.Sprintf("%020d-%s.json", seq, actionLogShortHash(hash)))
}

// ActionLogForkKey is a fork copy's key: the history it came from groups
// a run of them, and the hash tells two forks of one seq apart, so a
// retry writes the same key again.
func ActionLogForkKey(prefix, cell, fork string, seq uint64, hash string) string {
	return path.Join(prefix, "action-log", "cell="+actionLogSafe(cell), "forks", actionLogSafe(fork),
		fmt.Sprintf("%020d-%s.json", seq, actionLogShortHash(hash)))
}

// actionLogShortHash is the first 16 characters of the hash, as a key
// part: 64 bits tell two events under one number apart.
func actionLogShortHash(hash string) string {
	short := actionLogSafe(hash)
	if len(short) > 16 {
		short = short[:16]
	}
	return short
}

// writeOnlyKey is obj's key on a stream that cannot read back: the fork
// key for a fork copy, else the number-and-hash key.
func (obj ActionLogObject) writeOnlyKey(prefix string) string {
	if obj.Fork != "" {
		return ActionLogForkKey(prefix, obj.Cell, obj.Fork, obj.Seq, obj.Hash)
	}
	return ActionLogEventKey(prefix, obj.Cell, obj.Seq, obj.Hash)
}

// objectKey is obj's key: the fork key when obj is a fork copy.
func (obj ActionLogObject) objectKey(prefix string) string {
	if obj.Fork != "" {
		return ActionLogForkKey(prefix, obj.Cell, obj.Fork, obj.Seq, obj.Hash)
	}
	return ActionLogKey(prefix, obj.Cell, obj.Seq)
}

// actionLogSafe keeps a key part one path segment: no separators, no dot
// names, never empty.
func actionLogSafe(s string) string {
	s = strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(strings.TrimSpace(s))
	if s == "" || s == "." || s == ".." {
		return "unknown"
	}
	return s
}

// actionLogObjectHash is the "hash" of an object this stream holds.
func actionLogObjectHash(body []byte) (string, error) {
	var head struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(body, &head); err != nil {
		return "", fmt.Errorf("audit export: the action-log object is not JSON: %w", err)
	}
	return head.Hash, nil
}

// actionLogHashOf is the hash of an object a backend read back.
func actionLogHashOf(body []byte, found bool, err error) (string, bool, error) {
	if err != nil || !found {
		return "", false, err
	}
	hash, err := actionLogObjectHash(body)
	return hash, err == nil, err
}

// ActionLogCallReader reads back the admin call of the event a stream
// holds at seq: the S3 and file backends can; a webhook, a bus and stdout
// cannot. A gateway whose cursor jumped past events another gateway
// exported reads their calls with it (internal/actionlogexport), so its
// index of the cell's calls has no hole. ok is false when the stream
// holds no event at seq, or a gap marker.
type ActionLogCallReader interface {
	ActionLogCall(ctx context.Context, cell string, seq uint64) (call ActionLogEventCall, ok bool, err error)
}

// ActionLogEventCall is the admin call an exported event names: its id
// ("" for a system change) and its route, the kind of call it was.
type ActionLogEventCall struct {
	ID, Route string
}

// actionLogCallOf is the call of an object a backend read back. The
// object is internal/actionlogexport's: the event sits under "event".
func actionLogCallOf(body []byte, found bool, err error) (ActionLogEventCall, bool, error) {
	if err != nil || !found {
		return ActionLogEventCall{}, false, err
	}
	var obj struct {
		Event struct {
			Phase     string `json:"phase"`
			Action    string `json:"action"`
			ActorKind string `json:"actor_kind"`
			CallID    string `json:"call_id"`
			Route     string `json:"route"`
		} `json:"event"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		return ActionLogEventCall{}, false, fmt.Errorf("audit export: the action-log object is not JSON: %w", err)
	}
	// A gap marker stands for events nobody holds, and the stub a gateway
	// writes for an event it refused stands for one whose call is not
	// known; an object with no phase is not one this stream wrote.
	stub := obj.Event.Action == "action_log.refused" && obj.Event.ActorKind == "gateway"
	if obj.Event.Phase == "" || obj.Event.Phase == "gap" || stub {
		return ActionLogEventCall{}, false, nil
	}
	return ActionLogEventCall{ID: obj.Event.CallID, Route: obj.Event.Route}, true, nil
}

// actionLogCompare is the outcome of finding body under obj's key.
func actionLogCompare(obj ActionLogObject, body []byte) (ActionLogPut, error) {
	hash, err := actionLogObjectHash(body)
	if err != nil {
		// Not an object this stream wrote (or a torn write by a tool that
		// is not this one): another event stands there, as far as this
		// event is concerned, and the fork copy keeps it.
		return ActionLogPutOther, nil
	}
	if hash == obj.Hash {
		return ActionLogPutSame, nil
	}
	return ActionLogPutOther, nil
}

// actionLogLine is obj's body as one NDJSON line, the wire form the
// streams with no read-back share with node batches.
func actionLogLine(obj ActionLogObject) []byte {
	// A fresh slice, so the newline never lands in obj.Body's spare
	// capacity.
	return append(append([]byte(nil), bytes.TrimRight(obj.Body, "\n")...), '\n')
}

// s3GetObjectAPI is the read the stream needs on top of the batch put.
// The production client (s3.Client) has both; a batch-only fake does not,
// and the stream then answers ErrNotImplemented.
type s3GetObjectAPI interface {
	GetObject(ctx context.Context, in *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// httpStatusOf is the HTTP status the SDK's error carries, 0 for none.
func httpStatusOf(err error) int {
	var re interface{ HTTPStatusCode() int }
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}

// s3ReadActionLog reads the object at key: ok false when there is none.
//
// The stream needs s3:GetObject on <prefix>/action-log/* only, never on
// the node batches: a node still cannot read the audit trail it ships.
// Without s3:ListBucket, S3 answers a read of a missing key with 403, not
// 404, so 403 counts as "none" here too. The write after it is
// conditional, so a key that was there after all answers 412, and that
// read must work (PutActionLog).
func (b *s3Backend) s3ReadActionLog(ctx context.Context, get s3GetObjectAPI, key string) ([]byte, bool, error) {
	out, err := get.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(b.bucket), Key: aws.String(key)})
	if s := httpStatusOf(err); s == http.StatusNotFound || s == http.StatusForbidden {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer out.Body.Close()
	body, err := io.ReadAll(io.LimitReader(out.Body, ActionLogObjectMax))
	if err != nil {
		return nil, false, err
	}
	return body, true, nil
}

// PutActionLog reads the key first, then writes with If-None-Match. The
// read is not only a shortcut: an S3-compatible store that ignores
// If-None-Match would otherwise overwrite an event already exported. The
// conditional write then covers the race between two gateways.
func (b *s3Backend) PutActionLog(ctx context.Context, obj ActionLogObject) (ActionLogPut, error) {
	get, ok := b.api.(s3GetObjectAPI)
	if !ok {
		return 0, fmt.Errorf("%w: this S3 client cannot read the action-log stream back", ErrNotImplemented)
	}
	key := obj.objectKey(b.prefix)
	if body, found, err := b.s3ReadActionLog(ctx, get, key); err != nil {
		return 0, b.h.markErr(Temporary(err))
	} else if found {
		return actionLogCompare(obj, body)
	}
	_, err := b.api.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(b.bucket),
		Key:           aws.String(key),
		Body:          bytes.NewReader(obj.Body),
		ContentType:   aws.String("application/json"),
		ContentLength: aws.Int64(int64(len(obj.Body))),
		IfNoneMatch:   aws.String("*"),
		Metadata: map[string]string{
			"aerol-action-log-cell": obj.Cell,
			"aerol-action-log-seq":  strconv.FormatUint(obj.Seq, 10),
			"aerol-action-log-hash": obj.Hash,
		},
	})
	if httpStatusOf(err) == http.StatusPreconditionFailed {
		// The key is taken: another gateway wrote it, or the read above
		// could not see it. Only its hash says whether it is this event.
		body, found, rerr := b.s3ReadActionLog(ctx, get, key)
		if rerr == nil && !found {
			rerr = fmt.Errorf("the gateway needs s3:GetObject on %s/%s* to compare it", b.bucket, path.Join(b.prefix, "action-log")+"/")
		}
		if rerr != nil {
			return 0, b.h.markErr(Temporary(fmt.Errorf("action-log key %s is taken and cannot be read: %w", key, rerr)))
		}
		return actionLogCompare(obj, body)
	}
	if err != nil {
		// 409 ConditionalRequestConflict (two conditional puts at once)
		// is retried like the rest.
		return 0, b.h.markErr(Temporary(err))
	}
	b.h.markOK(1)
	return ActionLogPutWritten, nil
}

// ActionLogHash reads the event the bucket holds at seq.
func (b *s3Backend) ActionLogHash(ctx context.Context, cell string, seq uint64) (string, bool, error) {
	return actionLogHashOf(b.actionLogBody(ctx, cell, seq))
}

// ActionLogCall reads the call of the event the bucket holds at seq.
func (b *s3Backend) ActionLogCall(ctx context.Context, cell string, seq uint64) (ActionLogEventCall, bool, error) {
	return actionLogCallOf(b.actionLogBody(ctx, cell, seq))
}

// actionLogBody reads the object the bucket holds at seq.
func (b *s3Backend) actionLogBody(ctx context.Context, cell string, seq uint64) ([]byte, bool, error) {
	get, ok := b.api.(s3GetObjectAPI)
	if !ok {
		return nil, false, fmt.Errorf("%w: this S3 client cannot read the action-log stream back", ErrNotImplemented)
	}
	return b.s3ReadActionLog(ctx, get, ActionLogKey(b.prefix, cell, seq))
}

// actionLogPath is the file backend's object path: the stream sits in the
// directory of the batch file, so one volume holds both. Not for stdout.
func (b *fileBackend) actionLogPath(key string) string {
	return filepath.Join(filepath.Dir(b.path), filepath.FromSlash(key))
}

// PutActionLog writes the object to a temporary file and links it into
// place: a link never replaces a file, so a key already taken (by this
// node before a restart, or by another gateway on a shared volume) is
// found, never overwritten, and a crash leaves no torn object. On stdout
// it writes the line, as the batches do.
func (b *fileBackend) PutActionLog(_ context.Context, obj ActionLogObject) (ActionLogPut, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path == "-" {
		if _, err := b.w.Write(actionLogLine(obj)); err != nil {
			return 0, b.h.markErr(Temporary(err))
		}
		b.h.markOK(1)
		return ActionLogPutWritten, nil
	}
	final := b.actionLogPath(obj.objectKey(""))
	body, err := os.ReadFile(final)
	switch {
	case err == nil:
		return actionLogCompare(obj, body)
	case !errors.Is(err, fs.ErrNotExist):
		// Something stands there that this node cannot read: never write
		// past it.
		return 0, b.h.markErr(Temporary(err))
	}
	dir := filepath.Dir(final)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, b.h.markErr(Temporary(err))
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return 0, b.h.markErr(Temporary(err))
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(obj.Body)
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return 0, b.h.markErr(Temporary(werr))
	}
	return b.linkActionLog(tmp.Name(), final, obj)
}

// linkActionLog links the written temporary file in at final. A key taken
// since the read before it (another gateway on a shared volume) is found
// and compared, never replaced.
func (b *fileBackend) linkActionLog(tmp, final string, obj ActionLogObject) (ActionLogPut, error) {
	err := os.Link(tmp, final)
	if errors.Is(err, fs.ErrExist) {
		body, rerr := os.ReadFile(final)
		if rerr != nil {
			return 0, b.h.markErr(Temporary(rerr))
		}
		return actionLogCompare(obj, body)
	}
	if err != nil {
		return 0, b.h.markErr(Temporary(err))
	}
	if d, err := os.Open(filepath.Dir(final)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	b.h.markOK(1)
	return ActionLogPutWritten, nil
}

// ActionLogHash reads the event the directory holds at seq.
func (b *fileBackend) ActionLogHash(_ context.Context, cell string, seq uint64) (string, bool, error) {
	return actionLogHashOf(b.actionLogBody(cell, seq))
}

// ActionLogCall reads the call of the event the directory holds at seq.
func (b *fileBackend) ActionLogCall(_ context.Context, cell string, seq uint64) (ActionLogEventCall, bool, error) {
	return actionLogCallOf(b.actionLogBody(cell, seq))
}

// actionLogBody reads the object the directory holds at seq.
func (b *fileBackend) actionLogBody(cell string, seq uint64) ([]byte, bool, error) {
	if b.path == "-" {
		return nil, false, fmt.Errorf("%w: stdout cannot read the action-log stream back", ErrNotImplemented)
	}
	body, err := os.ReadFile(b.actionLogPath(ActionLogKey("", cell, seq)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return body, true, nil
}

// PutActionLog posts the event as one NDJSON line. Its number-and-hash
// key (ActionLogEventKey) goes as the idempotency key, and as the batch
// id, so a receiver that dedups node batches dedups these too, and never
// drops another event under the same number. A 409 is what a receiver
// with the usual Idempotency-Key rule answers while the first write of
// the key is still in flight: the same write, so it is retried, never
// read as a fork.
func (b *webhookBackend) PutActionLog(ctx context.Context, obj ActionLogObject) (ActionLogPut, error) {
	body := actionLogLine(obj)
	key := obj.writeOnlyKey("")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return 0, b.h.markErr(err)
	}
	req.Header.Set("Content-Type", ContentTypeNDJSON)
	req.Header.Set(HeaderActionLogKey, key)
	req.Header.Set(HeaderActionLogCell, obj.Cell)
	req.Header.Set(HeaderActionLogSeq, strconv.FormatUint(obj.Seq, 10))
	req.Header.Set(HeaderActionLogHash, obj.Hash)
	if obj.Fork != "" {
		req.Header.Set(HeaderActionLogFork, obj.Fork)
	}
	req.Header.Set(HeaderBatchID, key)
	req.Header.Set("Idempotency-Key", key)
	if b.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.cfg.BearerToken)
	}
	if b.cfg.HMACKey != "" {
		req.Header.Set(HeaderSignature, SignBody(b.cfg.HMACKey, body))
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, b.h.markErr(Temporary(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		b.h.markOK(1)
		return ActionLogPutWritten, nil
	case resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return 0, b.h.markErr(Temporary(fmt.Errorf("audit export webhook status %d", resp.StatusCode)))
	}
	return 0, b.h.markErr(fmt.Errorf("audit export webhook status %d", resp.StatusCode))
}

// ActionLogHash: a webhook cannot be read back.
func (b *webhookBackend) ActionLogHash(context.Context, string, uint64) (string, bool, error) {
	return "", false, fmt.Errorf("%w: a webhook cannot read the action-log stream back", ErrNotImplemented)
}

// PutActionLog publishes the event with its number-and-hash key
// (ActionLogEventKey) as the message key. A compacted topic keeps the
// last message per key, so it keeps one copy of each event, and a
// restored cell's event under an old number, with another hash, sits next
// to the old one instead of replacing it.
func (b *busBackend) PutActionLog(ctx context.Context, obj ActionLogObject) (ActionLogPut, error) {
	if err := b.pub.Publish(ctx, b.topic, obj.writeOnlyKey(""), actionLogLine(obj)); err != nil {
		return 0, b.h.markErr(Temporary(err))
	}
	b.h.markOK(1)
	return ActionLogPutWritten, nil
}

// ActionLogHash: a bus cannot be read back.
func (b *busBackend) ActionLogHash(context.Context, string, uint64) (string, bool, error) {
	return "", false, fmt.Errorf("%w: a bus cannot read the action-log stream back", ErrNotImplemented)
}
