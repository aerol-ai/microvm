package auditwitness

import (
	"context"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// A move's pinned head carries a note (HeadRecord.Handoff) saying where the
// records it lists went. A verifier that walks every target needs those
// notes before it walks any of them, and finding them among a node's heads
// means reading every head body of the window: 2,880 a day per node. So
// the witness also writes the pinned head's body once more, under its own
// key in the node's prefix (HandoffKey), where one listing finds every move
// a node handed off. It is locked like a head, and the head stays the
// proof: a verifier checks that the note's head is a real pinned head
// before it trusts the note.

// handoffDir is the folder of a node's handoff notes.
const handoffDir = "handoffs"

// handoffReadParallel bounds the note reads one listing starts at once.
const handoffReadParallel = 16

// HandoffKey is where nodeID's note for the pinned head written on day
// lives. Its own folder, and no "day=" in it, so neither a head listing
// nor the newest-day search ever reads it as a head.
func HandoffKey(prefix, nodeID string, day time.Time, head string) string {
	return path.Join(cleanPrefix(prefix), "node="+nodeID, handoffDir, day.UTC().Format("2006-01-02"), head+".json")
}

// HandoffRecord is one note as a reader finds it.
type HandoffRecord struct {
	// HeadHex is the pinned head; At is when the witness stored the note.
	HeadHex string
	At      time.Time
	Note    HandoffNote
	Key     string
}

// Handoffs lists nodeID's handoff notes stored on or after the day before
// since, oldest first. One listing, and one read per note. bad lists keys
// that hold something other than their head's note: the node never writes
// one, so each is a write by someone else, reported and never trusted.
func (r *Reader) Handoffs(ctx context.Context, nodeID string, since time.Time) (recs []HandoffRecord, bad []string, err error) {
	w := r.w
	prefix := path.Join(cleanPrefix(w.prefix), "node="+nodeID, handoffDir) + "/"
	in := &s3.ListObjectVersionsInput{Bucket: aws.String(w.bucket), Prefix: aws.String(prefix)}
	if !since.IsZero() {
		in.KeyMarker = aws.String(prefix + since.UTC().AddDate(0, 0, -1).Format("2006-01-02"))
	}
	type version struct{ key, id string }
	var versions []version
	for {
		out, err := w.api.ListObjectVersions(ctx, in)
		if err != nil {
			return nil, nil, fmt.Errorf("audit witness reader: list handoffs in s3://%s/%s: %w", w.bucket, prefix, err)
		}
		for _, v := range out.Versions {
			if key := aws.ToString(v.Key); strings.HasSuffix(key, ".json") {
				versions = append(versions, version{key, aws.ToString(v.VersionId)})
			}
		}
		if !aws.ToBool(out.IsTruncated) {
			break
		}
		in.KeyMarker, in.VersionIdMarker = out.NextKeyMarker, out.NextVersionIdMarker
	}
	// One read per note, handoffReadParallel at once: a node that handed
	// off a whole fleet's sandboxes has thousands.
	type read struct {
		rec HandoffRecord
		bad bool
		err error
	}
	reads := make([]read, len(versions))
	sem := make(chan struct{}, handoffReadParallel)
	var wg sync.WaitGroup
	for i, v := range versions {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out, err := w.api.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(w.bucket), Key: aws.String(v.key), VersionId: aws.String(v.id)})
			if err != nil {
				reads[i].err = fmt.Errorf("audit witness reader: read %s version %s: %w", v.key, v.id, err)
				return
			}
			body, err := io.ReadAll(io.LimitReader(out.Body, maxHeadBody+1))
			_ = out.Body.Close()
			if err != nil {
				reads[i].err = fmt.Errorf("audit witness reader: read %s version %s: %w", v.key, v.id, err)
				return
			}
			rec, perr := ParseHeadRecord(body, nodeID)
			if len(body) > maxHeadBody || perr != nil || rec.Handoff == nil || !strings.HasSuffix(v.key, "/"+rec.HeadHex+".json") {
				reads[i].bad = true
				return
			}
			reads[i].rec = HandoffRecord{HeadHex: rec.HeadHex, At: aws.ToTime(out.LastModified).UTC(), Note: *rec.Handoff, Key: v.key}
		}()
	}
	wg.Wait()
	for i, r := range reads {
		switch {
		case r.err != nil:
			return nil, nil, r.err
		case r.bad:
			bad = append(bad, versions[i].key+"@"+versions[i].id)
		default:
			recs = append(recs, r.rec)
		}
	}
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].At.Before(recs[j].At) })
	return recs, bad, nil
}
