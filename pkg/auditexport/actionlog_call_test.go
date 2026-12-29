package auditexport

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// callObject is an exported event with a call id, a route and a phase, as
// internal/actionlogexport writes it.
func callObject(seq uint64, phase, call, route string) ActionLogObject {
	return ActionLogObject{Cell: "cell-1", Seq: seq, Hash: "h",
		Body: []byte(`{"cell":"cell-1","hash":"h","event":{"phase":"` + phase + `","call_id":"` + call + `","route":"` + route + `"}}`)}
}

// The S3 and file backends read an event's call back; a gap marker, a
// gateway's stub for an event it refused, an object with no phase and a
// missing key read as no event (a refused event of the cell's own is an
// event); an object that is not JSON is an error; stdout and an S3 client
// with no read cannot, and a webhook and a bus do not offer it.
func TestActionLogCallReadBack(t *testing.T) {
	ctx := context.Background()
	s3b, fake := newS3Stream(t)
	fb, err := newFileBackend(BackendFile, filepath.Join(t.TempDir(), "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]interface {
		ActionLogStream
		ActionLogCallReader
	}{"s3": s3b, "file": fb} {
		const evacuate = "POST /v1/cluster/nodes/{id}/evacuate"
		for _, o := range []ActionLogObject{callObject(1, "intent", "call-1", evacuate), callObject(2, "outcome", "", ""), callObject(3, "gap", "", ""),
			{Cell: "cell-1", Seq: 4, Hash: "h", Body: []byte(`{"cell":"cell-1","hash":"h"}`)},
			{Cell: "cell-1", Seq: 6, Hash: "h", Body: []byte(`{"cell":"cell-1","hash":"h","event":{"phase":"refused","action":"action_log.refused","actor_kind":"gateway"}}`)},
			{Cell: "cell-1", Seq: 7, Hash: "h", Body: []byte(`{"cell":"cell-1","hash":"h","event":{"phase":"refused","action":"node.evacuate","actor_kind":"fleet_ticket","call_id":"call-7","route":"` + evacuate + `"}}`)}} {
			if _, err := b.PutActionLog(ctx, o); err != nil {
				t.Fatalf("%s: put %d: %v", name, o.Seq, err)
			}
		}
		for _, c := range []struct {
			seq  uint64
			call ActionLogEventCall
			ok   bool
		}{{1, ActionLogEventCall{ID: "call-1", Route: evacuate}, true}, {2, ActionLogEventCall{}, true}, {3, ActionLogEventCall{}, false},
			{4, ActionLogEventCall{}, false}, {6, ActionLogEventCall{}, false}, {7, ActionLogEventCall{ID: "call-7", Route: evacuate}, true},
			{9, ActionLogEventCall{}, false}} {
			if call, ok, err := b.ActionLogCall(ctx, "cell-1", c.seq); err != nil || ok != c.ok || call != c.call {
				t.Fatalf("%s: call at %d = %+v %v %v", name, c.seq, call, ok, err)
			}
		}
	}

	fake.put(ActionLogKey("audit", "cell-1", 5), []byte("not json"))
	if _, ok, err := s3b.ActionLogCall(ctx, "cell-1", 5); err == nil || ok {
		t.Fatalf("s3: an object that is not JSON = %v %v", ok, err)
	}
	torn := filepath.Join(filepath.Dir(fb.path), filepath.FromSlash(ActionLogKey("", "cell-1", 5)))
	if err := os.WriteFile(torn, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := fb.ActionLogCall(ctx, "cell-1", 5); err == nil || ok {
		t.Fatalf("file: a torn object = %v %v", ok, err)
	}
	if err := os.Chmod(torn, 0); err == nil && os.Getuid() != 0 {
		if _, _, err := fb.ActionLogCall(ctx, "cell-1", 5); err == nil {
			t.Fatal("file: an object it cannot read answered")
		}
	}

	if _, _, err := newS3Backend(&fakeS3{}, S3Config{Bucket: "bucket"}).ActionLogCall(ctx, "cell-1", 1); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("an S3 client with no read = %v", err)
	}
	var out bytes.Buffer
	stdout, err := newFileBackend(BackendStdout, "-", &out)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := stdout.ActionLogCall(ctx, "cell-1", 1); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("stdout = %v", err)
	}
	var webhook, bus any = &webhookBackend{}, &busBackend{}
	if _, ok := webhook.(ActionLogCallReader); ok {
		t.Fatal("a webhook offers a read-back")
	}
	if _, ok := bus.(ActionLogCallReader); ok {
		t.Fatal("a bus offers a read-back")
	}
}
