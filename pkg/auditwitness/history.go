package auditwitness

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// WitnessedHead is one locked version of a node's head key: what the
// offline verifier checks against the chain.
type WitnessedHead struct {
	HeadHex string
	// LastModified is S3's clock, not the node's: a node can neither choose
	// nor change it, which is what makes it the witness time.
	LastModified time.Time
	Key          string
	VersionID    string
	// Day is the UTC date in the key, as the node's clock saw it.
	Day string
	// Handoff is the note a move's pinned head carries, or nil.
	Handoff *HandoffNote
}

// History is one node's witnessed heads in witness order, oldest first.
type History struct {
	NodeID string
	Heads  []WitnessedHead
	// HiddenKeys are head keys that carry a delete marker. The daemon never
	// deletes, so each one is an attempt to hide a head.
	HiddenKeys []string
	// BadDayKeys are folders under the node that start with "day=" but name
	// no date. The daemon never writes one, and sorting them as days would
	// move the newest day or the anchor, so they are skipped and reported.
	BadDayKeys []string
	// FutureDayKeys are day folders after tomorrow, by this reader's clock.
	// A node writes today's folder by its own clock, so a little skew
	// reaches tomorrow at most. Sorted as days, one would become the newest
	// day and hide a silent node, so they are skipped and reported too.
	FutureDayKeys []string
	// NewestDay is the newest day prefix with any version, "" when none: the
	// verifier's "silent node" check, since a live node writes at least one
	// head a day (D20).
	NewestDay string
	// Prior is the newest head from before the days History read, when one
	// exists. A node that was down across the window's start comes back
	// re-shipping that same head, and a head equal to its predecessor needs
	// no records to link; without Prior the verifier would demand records
	// older than its evidence and fail an honest node.
	Prior *WitnessedHead
}

// defaultHistoryConcurrency bounds parallel version reads. Each node ships
// up to 2,880 versions a day; one at a time is far too slow for an audit,
// unbounded is rude to the bucket.
const defaultHistoryConcurrency = 16

// Nodes lists the node ids that have heads under the prefix.
func (r *Reader) Nodes(ctx context.Context) ([]string, error) {
	w := r.w
	prefix := cleanPrefix(w.prefix)
	if prefix != "" {
		prefix += "/"
	}
	in := &s3.ListObjectVersionsInput{Bucket: aws.String(w.bucket), Prefix: aws.String(prefix + "node="), Delimiter: aws.String("/")}
	var ids []string
	for {
		out, err := w.api.ListObjectVersions(ctx, in)
		if err != nil {
			return nil, fmt.Errorf("audit witness reader: list nodes in s3://%s/%s: %w", w.bucket, prefix, err)
		}
		for _, cp := range out.CommonPrefixes {
			id := strings.TrimSuffix(strings.TrimPrefix(aws.ToString(cp.Prefix), prefix+"node="), "/")
			if id != "" {
				ids = append(ids, id)
			}
		}
		if !aws.ToBool(out.IsTruncated) {
			break
		}
		in.KeyMarker, in.VersionIdMarker = out.NextKeyMarker, out.NextVersionIdMarker
	}
	sort.Strings(ids)
	return ids, nil
}

// History reads nodeID's heads from the day before since onward, in witness
// order: S3's own version order inside a key, LastModified across keys, ties
// broken by the day key. LastModified alone is not enough: list results
// carry it only to the second, and a re-ship can land in the same second as
// the ship before it (D22). Heads older than the day before since are not
// read at all; the verifier would only list them.
func (r *Reader) History(ctx context.Context, nodeID string, since time.Time) (History, error) {
	return r.history(ctx, nodeID, since, "")
}

// HeadsOn reads nodeID's heads of one UTC day, in witness order: what a
// verifier needs to find a move's pinned head without the whole window.
func (r *Reader) HeadsOn(ctx context.Context, nodeID string, day time.Time) ([]WitnessedHead, error) {
	d := day.UTC().Format("2006-01-02")
	h, err := r.history(ctx, nodeID, day.UTC().AddDate(0, 0, 1), d)
	return h.Heads, err
}

// Anchor reads nodeID's retention anchor (#2666): the current version of
// its newest head key on or before day, with the witness's time for it
// (auditlog.AnchorDayFor names the day). nil when the node has no key that
// old, or the key is hidden behind a delete marker. keyDay is the start of
// the key's day. One listing of the node's days and one read, whatever the
// window.
func (r *Reader) Anchor(ctx context.Context, nodeID string, day time.Time) (h *WitnessedHead, keyDay time.Time, err error) {
	return r.w.anchor(ctx, nodeID, day)
}

func (w *s3Witness) anchor(ctx context.Context, nodeID string, day time.Time) (*WitnessedHead, time.Time, error) {
	days, _, _, err := w.dayPrefixes(ctx, nodeID)
	if err != nil {
		return nil, time.Time{}, err
	}
	// The newest key before the day after: on or before day.
	d := newestBefore(days, "day="+day.UTC().AddDate(0, 0, 1).Format("2006-01-02"))
	if d == "" {
		return nil, time.Time{}, nil
	}
	h, err := w.currentHead(ctx, nodeID, NodePrefix(w.prefix, nodeID)+d+headFile)
	if err != nil || h == nil {
		return nil, time.Time{}, err
	}
	return h, dayStart(d), nil
}

// history is History, stopping after the key of day until when it is set.
func (r *Reader) history(ctx context.Context, nodeID string, since time.Time, until string) (History, error) {
	w := r.w
	h := History{NodeID: nodeID}
	days, bad, future, err := w.dayPrefixes(ctx, nodeID)
	if err != nil {
		return h, err
	}
	h.BadDayKeys, h.FutureDayKeys = bad, future
	if len(days)+len(bad)+len(future) == 0 {
		return h, nil
	}
	// The listing below reads every folder from the day before since on,
	// skipped ones too, as it does next to real days. A folder after
	// tomorrow always sorts there, so a forged head in one is checked like
	// any other head instead of going unseen. A folder that names no date
	// is read only when it sorts there.
	if len(days) > 0 {
		h.NewestDay = strings.TrimSuffix(strings.TrimPrefix(days[len(days)-1], "day="), "/")
	}

	prefix := NodePrefix(w.prefix, nodeID)
	in := &s3.ListObjectVersionsInput{Bucket: aws.String(w.bucket), Prefix: aws.String(prefix)}
	if !since.IsZero() {
		// Keys sort by day, so a key marker skips every older day without
		// reading it.
		start := "day=" + since.UTC().AddDate(0, 0, -1).Format("2006-01-02")
		in.KeyMarker = aws.String(prefix + start)
		if prior := newestBefore(days, start); prior != "" {
			if h.Prior, err = w.currentHead(ctx, nodeID, prefix+prior+headFile); err != nil {
				return h, err
			}
		}
	}
	type version struct {
		head WitnessedHead
		etag string
	}
	var (
		perKey  []version
		lastKey string
		all     []version
		hidden  = map[string]bool{}
		done    bool
	)
	flush := func() {
		// S3 lists a key's versions newest first; witness order is oldest
		// first.
		for i := len(perKey) - 1; i >= 0; i-- {
			all = append(all, perKey[i])
		}
		perKey = perKey[:0]
	}
	for {
		out, err := w.api.ListObjectVersions(ctx, in)
		if err != nil {
			return h, fmt.Errorf("audit witness reader: list versions in s3://%s/%s: %w", w.bucket, prefix, err)
		}
		for _, v := range out.Versions {
			key := aws.ToString(v.Key)
			if !strings.HasSuffix(key, "/"+headFile) {
				continue
			}
			if until != "" && dayOfKey(key) > until {
				done = true
				break
			}
			if key != lastKey {
				flush()
				lastKey = key
			}
			perKey = append(perKey, version{
				head: WitnessedHead{
					LastModified: aws.ToTime(v.LastModified).UTC(),
					Key:          key,
					VersionID:    aws.ToString(v.VersionId),
					Day:          dayOfKey(key),
				},
				etag: aws.ToString(v.ETag),
			})
		}
		for _, m := range out.DeleteMarkers {
			hidden[aws.ToString(m.Key)] = true
		}
		if done || !aws.ToBool(out.IsTruncated) {
			break
		}
		in.KeyMarker, in.VersionIdMarker = out.NextKeyMarker, out.NextVersionIdMarker
	}
	flush()
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i].head, all[j].head
		if !a.LastModified.Equal(b.LastModified) {
			return a.LastModified.Before(b.LastModified)
		}
		return a.Day < b.Day
	})
	for k := range hidden {
		h.HiddenKeys = append(h.HiddenKeys, k)
	}
	sort.Strings(h.HiddenKeys)

	// Read every distinct body once. Identical bodies share an ETag, so a
	// head re-shipped unchanged (D20, D23) costs no extra read.
	heads := make([]WitnessedHead, len(all))
	groups := map[string][]int{}
	var order []string
	for i, v := range all {
		heads[i] = v.head
		key := v.etag
		if key == "" {
			// No ETag to share: read this version on its own.
			key = v.head.Key + "#" + v.head.VersionID
		}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], i)
	}
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
		sem      = make(chan struct{}, defaultHistoryConcurrency)
	)
	for _, key := range order {
		idx := groups[key]
		first := all[idx[0]].head
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			rec, err := w.readVersion(ctx, nodeID, first.Key, first.VersionID)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			for _, i := range idx {
				heads[i].HeadHex, heads[i].Handoff = rec.HeadHex, rec.Handoff
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return h, firstErr
	}
	h.Heads = heads
	return h, nil
}

// dayPrefixes lists nodeID's day prefixes ("day=2026-10-11/"), oldest first,
// with ListObjectVersions so a day hidden behind a delete marker still
// counts (C2). bad are the folders that start with "day=" but name no date,
// and future the days after tomorrow (History.FutureDayKeys): neither is in
// days.
func (w *s3Witness) dayPrefixes(ctx context.Context, nodeID string) (days, bad, future []string, err error) {
	prefix := NodePrefix(w.prefix, nodeID)
	last := "day=" + w.now().UTC().AddDate(0, 0, 1).Format("2006-01-02") + "/"
	in := &s3.ListObjectVersionsInput{Bucket: aws.String(w.bucket), Prefix: aws.String(prefix), Delimiter: aws.String("/")}
	for {
		out, err := w.api.ListObjectVersions(ctx, in)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("audit witness reader: list days in s3://%s/%s: %w", w.bucket, prefix, err)
		}
		for _, cp := range out.CommonPrefixes {
			day := strings.TrimPrefix(aws.ToString(cp.Prefix), prefix)
			switch {
			case !strings.HasPrefix(day, "day="):
			case !isDayPrefix(day):
				bad = append(bad, prefix+day)
			case day > last:
				future = append(future, prefix+day)
			default:
				days = append(days, day)
			}
		}
		if !aws.ToBool(out.IsTruncated) {
			break
		}
		in.KeyMarker, in.VersionIdMarker = out.NextKeyMarker, out.NextVersionIdMarker
	}
	sort.Strings(days)
	return days, bad, future, nil
}

// isDayPrefix reports whether p is "day=YYYY-MM-DD/" with a real date: the
// only folders the daemon writes heads under, and the only ones that sort
// as days.
func isDayPrefix(p string) bool {
	s, ok := strings.CutPrefix(p, "day=")
	if !ok {
		return false
	}
	s, ok = strings.CutSuffix(s, "/")
	if !ok {
		return false
	}
	d, err := time.Parse("2006-01-02", s)
	return err == nil && d.Format("2006-01-02") == s
}

// dayStart is the start of the day a prefix isDayPrefix accepted names.
func dayStart(p string) time.Time {
	d, _ := time.Parse("day=2006-01-02/", p)
	return d
}

// newestBefore is the newest day prefix strictly before start.
func newestBefore(days []string, start string) string {
	i := sort.SearchStrings(days, start)
	if i == 0 {
		return ""
	}
	return days[i-1]
}

// currentHead reads a key's current version. A key with no current version
// is hidden behind a delete marker (the daemon never deletes); the window's
// own listing reports hidden keys, so here it just means no prior head.
func (w *s3Witness) currentHead(ctx context.Context, nodeID, key string) (*WitnessedHead, error) {
	out, err := w.api.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(w.bucket), Key: aws.String(key)})
	if err != nil {
		if apiCode(err) == "NoSuchKey" {
			return nil, nil
		}
		return nil, fmt.Errorf("audit witness reader: read %s: %w", key, err)
	}
	defer out.Body.Close()
	body, err := io.ReadAll(io.LimitReader(out.Body, maxHeadBody+1))
	if err != nil {
		return nil, fmt.Errorf("audit witness reader: read %s: %w", key, err)
	}
	if len(body) > maxHeadBody {
		return nil, fmt.Errorf("audit witness reader: %s is larger than any head record", key)
	}
	rec, err := ParseHeadRecord(body, nodeID)
	if err != nil {
		return nil, fmt.Errorf("audit witness reader: %s: %w", key, err)
	}
	return &WitnessedHead{HeadHex: rec.HeadHex, LastModified: aws.ToTime(out.LastModified).UTC(), Key: key, VersionID: aws.ToString(out.VersionId), Day: dayOfKey(key),
		Handoff: rec.Handoff}, nil
}

func (w *s3Witness) readVersion(ctx context.Context, nodeID, key, versionID string) (HeadRecord, error) {
	out, err := w.api.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(w.bucket), Key: aws.String(key), VersionId: aws.String(versionID)})
	if err != nil {
		return HeadRecord{}, fmt.Errorf("audit witness reader: read %s version %s: %w", key, versionID, err)
	}
	defer out.Body.Close()
	body, err := io.ReadAll(io.LimitReader(out.Body, maxHeadBody+1))
	if err != nil {
		return HeadRecord{}, fmt.Errorf("audit witness reader: read %s version %s: %w", key, versionID, err)
	}
	if len(body) > maxHeadBody {
		return HeadRecord{}, fmt.Errorf("audit witness reader: %s version %s is larger than any head record", key, versionID)
	}
	rec, err := ParseHeadRecord(body, nodeID)
	if err != nil {
		return HeadRecord{}, fmt.Errorf("audit witness reader: %s version %s: %w", key, versionID, err)
	}
	return rec, nil
}

// dayOfKey returns the date in ".../day=<date>/head.json".
func dayOfKey(key string) string {
	i := strings.LastIndex(key, "/day=")
	if i < 0 {
		return ""
	}
	return strings.TrimSuffix(key[i+len("/day="):], "/"+headFile)
}
