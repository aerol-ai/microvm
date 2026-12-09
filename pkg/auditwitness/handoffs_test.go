package auditwitness

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// notedHead is a move's pinned head with its note.
func notedHead(head string) controlplane.AuditHead {
	return controlplane.AuditHead{NodeID: testNode, HeadHex: head, EventID: "ev-h",
		Handoff: &controlplane.AuditHandoffNote{Target: "node-b", Records: 3, Sandbox: "sha256:" + strings.Repeat("c", 64), RetentionDays: 30}}
}

// A pinned head with a note: the note rides in the head's body, and a copy
// of the body lands under the head's own handoff key, where a verifier
// finds every move a node handed off with one listing. A head without a
// note writes nothing more.
func TestWitnessStoresAHandoffNote(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	ctx := context.Background()
	plain := f.ship(t, headA)
	if plain.HandoffNoted || len(f.fake.Versions(testBucket, HandoffKey("witness/", testNode, f.day, headA))) != 0 {
		t.Fatal("a head without a note wrote a handoff note")
	}
	rec, err := f.w.WitnessHeads(ctx, []controlplane.AuditHead{notedHead(headB)})
	if err != nil || !rec.HandoffNoted || rec.ReceiptID == "" {
		t.Fatalf("receipt = %+v, %v", rec, err)
	}
	versions := f.fake.Versions(testBucket, HeadKey("witness/", testNode, f.day))
	var body HeadRecord
	if err := json.Unmarshal(versions[len(versions)-1].Body, &body); err != nil || body.Handoff == nil || body.Handoff.Target != "node-b" || body.Handoff.Records != 3 ||
		body.Handoff.RetentionDays == nil || *body.Handoff.RetentionDays != 30 {
		t.Fatalf("head body = %+v, %v", body, err)
	}
	if notes := f.fake.Versions(testBucket, HandoffKey("witness/", testNode, f.day, headB)); len(notes) != 1 {
		t.Fatalf("handoff key versions = %d", len(notes))
	}
	// A reader from before the field decodes the same body and ignores it.
	var old struct {
		NodeID          string    `json:"node_id"`
		HeadHex         string    `json:"head_hex"`
		EventID         string    `json:"event_id,omitempty"`
		Observed        time.Time `json:"observed"`
		SandboxdVersion string    `json:"sandboxd_version,omitempty"`
	}
	if err := json.Unmarshal(versions[len(versions)-1].Body, &old); err != nil || old.HeadHex != headB {
		t.Fatalf("an older reader = %+v, %v", old, err)
	}
	// The boot check reads the head as before.
	if got, ok, err := f.w.LastWitnessedHead(ctx, testNode); err != nil || !ok || got != headB {
		t.Fatalf("LastWitnessedHead = %q %v %v", got, ok, err)
	}

	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	h, err := r.History(ctx, testNode, f.day.Add(-time.Hour))
	if err != nil || len(h.Heads) != 2 || h.Heads[0].Handoff != nil || h.Heads[1].Handoff == nil || h.Heads[1].Handoff.Sandbox == "" {
		t.Fatalf("history = %+v, %v", h.Heads, err)
	}
	notes, bad, err := r.Handoffs(ctx, testNode, f.day.Add(-time.Hour))
	if err != nil || len(bad) != 0 || len(notes) != 1 || notes[0].HeadHex != headB || notes[0].Note.Target != "node-b" || notes[0].At.IsZero() {
		t.Fatalf("handoffs = %+v bad %v, %v", notes, bad, err)
	}
	// The newest day search and the node list never read a note as a head.
	if day, ok, err := f.w.newestDay(ctx, testNode); err != nil || !ok || !strings.HasPrefix(day, "day=") {
		t.Fatalf("newest day = %q %v %v", day, ok, err)
	}
	if nodes, err := r.Nodes(ctx); err != nil || len(nodes) != 1 || nodes[0] != testNode {
		t.Fatalf("nodes = %v, %v", nodes, err)
	}
	// Notes from before the window are not read.
	if old, _, err := r.Handoffs(ctx, testNode, f.day.AddDate(0, 0, 5)); err != nil || len(old) != 0 {
		t.Fatalf("handoffs after the window start = %+v, %v", old, err)
	}
}

// A key under the handoff folder that holds something else was written by
// another node with the shared role: it is reported, never trusted.
func TestHandoffsReportsANoteThatIsNotItsHeads(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	ctx := context.Background()
	if _, err := f.w.WitnessHeads(ctx, []controlplane.AuditHead{notedHead(headA)}); err != nil {
		t.Fatal(err)
	}
	f.fake.Put(testBucket, HandoffKey("witness/", testNode, f.day, headB), []byte(`{"node_id":"node-a","head_hex":"`+headA+`","handoff":{"target":"node-b","records":1}}`))
	f.fake.Put(testBucket, HandoffKey("witness/", testNode, f.day, strings.Repeat("d", 64)), []byte(`{"node_id":"node-a","head_hex":"`+strings.Repeat("d", 64)+`"}`))
	f.fake.Put(testBucket, HandoffKey("witness/", testNode, f.day, strings.Repeat("e", 64)), []byte(`not json`))
	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	notes, bad, err := r.Handoffs(ctx, testNode, time.Time{})
	if err != nil || len(notes) != 1 || notes[0].HeadHex != headA || len(bad) != 3 {
		t.Fatalf("notes %+v bad %v err %v", notes, bad, err)
	}
}

// failingNotes fails every write to a handoff key, or every listing.
type failingNotes struct {
	s3API
	list bool
}

func (f failingNotes) PutObject(ctx context.Context, in *s3.PutObjectInput, opts ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if strings.Contains(*in.Key, "/"+handoffDir+"/") {
		return nil, errors.New("access denied")
	}
	return f.s3API.PutObject(ctx, in, opts...)
}

func (f failingNotes) ListObjectVersions(ctx context.Context, in *s3.ListObjectVersionsInput, opts ...func(*s3.Options)) (*s3.ListObjectVersionsOutput, error) {
	if f.list {
		return nil, errors.New("s3 down")
	}
	return f.s3API.ListObjectVersions(ctx, in, opts...)
}

// A note that does not land leaves the head witnessed: the receipt says the
// note is missing, and the ship does not fail (which would make the node
// re-ship a head the witness holds). A listing that fails is an error.
func TestHandoffNoteThatDoesNotLand(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	f.w.api = failingNotes{s3API: f.w.api}
	rec, err := f.w.WitnessHeads(context.Background(), []controlplane.AuditHead{notedHead(headA)})
	if err != nil || rec.ReceiptID == "" || rec.HandoffNoted {
		t.Fatalf("receipt = %+v, %v", rec, err)
	}
	r := newReader(failingNotes{s3API: f.w.api, list: true}, testConfig(f.fake.URL).S3)
	if _, _, err := r.Handoffs(context.Background(), testNode, time.Time{}); err == nil {
		t.Fatal("a failed listing passed")
	}
}

// failingReads lists notes as the store has them, then fails each read:
// the call, or the body.
type failingReads struct {
	s3API
	body bool
}

type brokenBody struct{}

func (brokenBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
func (brokenBody) Close() error             { return nil }

func (f failingReads) GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	if !strings.Contains(*in.Key, "/"+handoffDir+"/") {
		return f.s3API.GetObject(ctx, in, opts...)
	}
	if f.body {
		return &s3.GetObjectOutput{Body: brokenBody{}}, nil
	}
	return nil, errors.New("s3 down")
}

// A node's notes are read many at once and come back oldest first; a note
// that cannot be read, or whose body breaks off, fails the listing rather
// than drop the move.
func TestHandoffsReadsManyNotes(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	ctx := context.Background()
	heads := []string{headA, headB, strings.Repeat("d", 64)}
	for _, h := range heads {
		if _, err := f.w.WitnessHeads(ctx, []controlplane.AuditHead{notedHead(h)}); err != nil {
			t.Fatal(err)
		}
	}
	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	recs, bad, err := r.Handoffs(ctx, testNode, time.Time{})
	if err != nil || len(bad) != 0 || len(recs) != len(heads) {
		t.Fatalf("handoffs = %d, bad %v, %v", len(recs), bad, err)
	}
	for i := 1; i < len(recs); i++ {
		if recs[i].At.Before(recs[i-1].At) {
			t.Fatal("notes not oldest first")
		}
	}
	for _, body := range []bool{false, true} {
		r := newReader(failingReads{s3API: f.w.api, body: body}, testConfig(f.fake.URL).S3)
		if _, _, err := r.Handoffs(ctx, testNode, time.Time{}); err == nil {
			t.Fatalf("a note that cannot be read (body %v) passed", body)
		}
	}
}
