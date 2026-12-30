package auditwitness

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditwitness/s3fake"
)

func headHex(i int) string { return fmt.Sprintf("%064x", i) }

func TestReaderHistoryOrderAndWindow(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	put := func(node string, day time.Time, i int) {
		f.fake.Put(testBucket, HeadKey("witness/", node, day), []byte(fmt.Sprintf(`{"node_id":%q,"head_hex":%q}`, node, headHex(i))))
	}
	clock := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)
	f.fake.SetClock(func() time.Time { return clock })
	// An old day the window skips without reading.
	put(testNode, clock, 1)
	// Three versions in one second on one key: only S3's version order can
	// tell them apart.
	clock = time.Date(2026, 10, 10, 23, 59, 59, 0, time.UTC)
	put(testNode, clock, 2)
	put(testNode, clock, 3)
	put(testNode, clock, 4)
	// The next day, written with a node clock that ran behind: the key says
	// the 10th, but S3 saw it after the 11th's first head.
	clock = time.Date(2026, 10, 11, 0, 0, 5, 0, time.UTC)
	put(testNode, clock, 5)
	clock = clock.Add(time.Second)
	put(testNode, time.Date(2026, 10, 10, 23, 59, 59, 0, time.UTC), 6)
	// An unchanged re-ship: same body, read once.
	clock = clock.Add(time.Second)
	put(testNode, clock, 5)
	put("node-b", clock, 9)
	f.fake.PutDeleteMarker(testBucket, HeadKey("witness/", "node-b", clock))

	before := f.fake.Ops()["GetObject"]
	h, err := r.History(context.Background(), testNode, time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, w := range h.Heads {
		got = append(got, w.HeadHex[len(w.HeadHex)-1:]+"@"+w.Day)
	}
	want := "2@2026-10-10,3@2026-10-10,4@2026-10-10,5@2026-10-11,6@2026-10-10,5@2026-10-11"
	if strings.Join(got, ",") != want {
		t.Fatalf("order = %v, want %s", got, want)
	}
	if h.NewestDay != "2026-10-11" || len(h.HiddenKeys) != 0 {
		t.Fatalf("history = %+v", h)
	}
	if h.Prior == nil || h.Prior.HeadHex != headHex(1) || h.Prior.Day != "2026-10-01" {
		t.Fatalf("prior = %+v, want the Oct 1 head", h.Prior)
	}
	if reads := f.fake.Ops()["GetObject"] - before; reads != 6 {
		t.Fatalf("reads = %d, want 6: five distinct bodies (the re-shipped one is read once) and the prior head", reads)
	}

	hb, err := r.History(context.Background(), "node-b", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(hb.HiddenKeys) != 1 || len(hb.Heads) != 1 {
		t.Fatalf("node-b = %+v", hb)
	}
	nodes, err := r.Nodes(context.Background())
	if err != nil || strings.Join(nodes, ",") != "node-a,node-b" {
		t.Fatalf("nodes = %v %v", nodes, err)
	}
	empty, err := r.History(context.Background(), "node-z", time.Time{})
	if err != nil || len(empty.Heads) != 0 || empty.NewestDay != "" {
		t.Fatalf("unknown node = %+v %v", empty, err)
	}
}

func TestReaderHistoryErrors(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	f.fake.Put(testBucket, HeadKey("witness/", testNode, f.day), []byte(`{"node_id":"other","head_hex":"aa"}`))
	if _, err := r.History(context.Background(), testNode, time.Time{}); err == nil || !strings.Contains(err.Error(), `names node "other"`) {
		t.Fatalf("err = %v", err)
	}
	f.fake.Put(testBucket, HeadKey("witness/", testNode, f.day), make([]byte, maxHeadBody+1))
	if _, err := r.History(context.Background(), testNode, time.Time{}); err == nil {
		t.Fatal("an oversized version must fail")
	}
	missing := newReader(f.w.api, testConfig(f.fake.URL).S3)
	missing.w.bucket = "nope"
	if _, err := missing.Nodes(context.Background()); err == nil {
		t.Fatal("listing a missing bucket must fail")
	}
	if _, err := missing.History(context.Background(), testNode, time.Time{}); err == nil {
		t.Fatal("history of a missing bucket must fail")
	}
}

// Nodes pages through more node prefixes than one listing returns, and an
// empty prefix lists from the bucket root.
func TestReaderNodesPagesAndRootPrefix(t *testing.T) {
	fake := s3fake.New()
	t.Cleanup(fake.Close)
	fake.CreateBucket(testBucket, lockedCompliance)
	day := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 1003; i++ {
		id := fmt.Sprintf("n%04d", i)
		fake.Put(testBucket, HeadKey("", id, day), []byte(fmt.Sprintf(`{"node_id":%q,"head_hex":"aa"}`, id)))
	}
	cfg := testConfig(fake.URL).S3
	cfg.Prefix = "/"
	r := newReader(testClient(t, fake.URL), cfg)
	nodes, err := r.Nodes(context.Background())
	if err != nil || len(nodes) != 1003 || nodes[0] != "n0000" || nodes[1002] != "n1002" {
		t.Fatalf("nodes = %d %v", len(nodes), err)
	}
}

// A prior day whose newest version is hidden yields no prior head; the
// window's own listing is where hidden keys are reported.
func TestReaderHistoryHiddenPriorDay(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	old := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	f.fake.Put(testBucket, HeadKey("witness/", testNode, old), []byte(fmt.Sprintf(`{"node_id":%q,"head_hex":"aa"}`, testNode)))
	f.fake.PutDeleteMarker(testBucket, HeadKey("witness/", testNode, old))
	f.ship(t, headA)
	h, err := r.History(context.Background(), testNode, f.day)
	if err != nil || h.Prior != nil || len(h.Heads) != 1 {
		t.Fatalf("history = %+v %v", h, err)
	}
	f.fake.Put(testBucket, HeadKey("witness/", testNode, old), []byte(`{"node_id":"other","head_hex":"aa"}`))
	if _, err := r.History(context.Background(), testNode, f.day); err == nil {
		t.Fatal("a prior head naming another node must fail")
	}
}

// HeadsOn reads one day key and stops there: what the verifier needs to
// find a move's pinned head, without reading the node's whole window.
func TestReaderHeadsOnReadsOneDay(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	put := func(day time.Time, i int) {
		f.fake.SetClock(func() time.Time { return day })
		f.fake.Put(testBucket, HeadKey("witness/", testNode, day), []byte(fmt.Sprintf(`{"node_id":%q,"head_hex":%q}`, testNode, headHex(i))))
	}
	day := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	put(day.AddDate(0, 0, -1), 1)
	put(day, 2)
	put(day.Add(time.Hour), 3)
	put(day.AddDate(0, 0, 1), 4)
	before := f.fake.Ops()["GetObject"]
	heads, err := r.HeadsOn(context.Background(), testNode, day)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, h := range heads {
		got = append(got, h.HeadHex[len(h.HeadHex)-1:]+"@"+h.Day)
	}
	if strings.Join(got, ",") != "2@2026-10-10,3@2026-10-10" {
		t.Fatalf("heads = %v", got)
	}
	// Two bodies of the day, and the day before's head as the prior.
	if reads := f.fake.Ops()["GetObject"] - before; reads != 3 {
		t.Fatalf("reads = %d, want 3: the next day's head is not read", reads)
	}
	if none, err := r.HeadsOn(context.Background(), testNode, day.AddDate(0, 0, 5)); err != nil || len(none) != 0 {
		t.Fatalf("an empty day = %v, %v", none, err)
	}
}

// Anchor reads the newest head key on or before the day, with the time the
// bucket stored its current version: the retention anchor (#2666). One
// listing of the node's days and one read, however old the day.
func TestReaderAnchorReadsTheNewestKeyOnOrBeforeTheDay(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	put := func(day time.Time, i int) {
		f.fake.SetClock(func() time.Time { return day.Add(23 * time.Hour) })
		f.fake.Put(testBucket, HeadKey("witness/", testNode, day), []byte(fmt.Sprintf(`{"node_id":%q,"head_hex":%q}`, testNode, headHex(i))))
	}
	d1 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	put(d1, 1)
	put(d1.AddDate(0, 0, 3), 2)
	put(d1.AddDate(0, 0, 4), 3)
	for _, tc := range []struct {
		day  time.Time
		want int // 0 for none
		on   time.Time
	}{
		{day: d1.AddDate(0, 0, -1)},
		{day: d1, want: 1, on: d1},
		{day: d1.AddDate(0, 0, 2), want: 1, on: d1},
		{day: d1.AddDate(0, 0, 3).Add(5 * time.Hour), want: 2, on: d1.AddDate(0, 0, 3)},
		{day: d1.AddDate(0, 0, 9), want: 3, on: d1.AddDate(0, 0, 4)},
	} {
		before := f.fake.Ops()["GetObject"]
		h, keyDay, err := r.Anchor(context.Background(), testNode, tc.day)
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == 0 {
			if h != nil {
				t.Fatalf("day %s: anchor %+v, want none", tc.day, h)
			}
			continue
		}
		if h == nil || h.HeadHex != headHex(tc.want) || h.Day != tc.on.Format("2006-01-02") || !keyDay.Equal(tc.on) || !h.LastModified.Equal(tc.on.Add(23*time.Hour)) {
			t.Fatalf("day %s: anchor %+v, want head %d stored on %s", tc.day, h, tc.want, tc.on)
		}
		if reads := f.fake.Ops()["GetObject"] - before; reads != 1 {
			t.Fatalf("day %s: reads = %d, want 1", tc.day, reads)
		}
	}

	// The witness side: the same read, for a prune.
	a, ok, err := f.w.AnchorHead(context.Background(), testNode, d1.AddDate(0, 0, 3))
	if err != nil || !ok || a.HeadHex != headHex(2) || !a.Day.Equal(d1.AddDate(0, 0, 3)) || !a.StoredAt.Equal(d1.AddDate(0, 0, 3).Add(23*time.Hour)) {
		t.Fatalf("AnchorHead = %+v %v %v", a, ok, err)
	}
	if _, ok, err := f.w.AnchorHead(context.Background(), testNode, d1.AddDate(0, 0, -1)); ok || err != nil {
		t.Fatalf("no key that old: %v %v", ok, err)
	}
	if _, ok, err := f.w.AnchorHead(context.Background(), StandaloneNodeID, d1); ok || err != nil {
		t.Fatalf("standalone: %v %v", ok, err)
	}
	// A key hidden behind a delete marker anchors nothing.
	f.fake.PutDeleteMarker(testBucket, HeadKey("witness/", testNode, d1.AddDate(0, 0, 4)))
	if h, _, err := r.Anchor(context.Background(), testNode, d1.AddDate(0, 0, 9)); err != nil || h != nil {
		t.Fatalf("hidden key: %+v %v", h, err)
	}
	f.fake.Put(testBucket, HeadKey("witness/", testNode, d1.AddDate(0, 0, 4)), []byte(`{"node_id":"other","head_hex":"aa"}`))
	if _, _, err := f.w.AnchorHead(context.Background(), testNode, d1.AddDate(0, 0, 9)); err == nil {
		t.Fatal("an anchor naming another node must fail")
	}
}

// TestReaderSkipsMalformedDayFolders (#2682 review): a folder that starts
// with "day=" but names no date would sort as a day. Between two days it
// would become the anchor; after them, the newest day. The reader skips
// it for both and reports it.
func TestReaderSkipsMalformedDayFolders(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	d1 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	put := func(key string, at time.Time, i int) {
		f.fake.SetClock(func() time.Time { return at })
		f.fake.Put(testBucket, key, []byte(fmt.Sprintf(`{"node_id":%q,"head_hex":%q}`, testNode, headHex(i))))
		f.fake.SetClock(nil)
	}
	put(HeadKey("witness/", testNode, d1), d1.Add(23*time.Hour), 1)
	put(HeadKey("witness/", testNode, d1.AddDate(0, 0, 1)), d1.AddDate(0, 0, 1).Add(23*time.Hour), 2)
	node := NodePrefix("witness/", testNode)
	put(node+"day=2026-10-01x/"+headFile, d1.Add(time.Hour), 3)
	put(node+"day=2026-13-01/"+headFile, d1.Add(time.Hour), 4)
	put(node+"day=9999/"+headFile, d1.Add(time.Hour), 5)
	h, _, err := r.Anchor(context.Background(), testNode, d1)
	if err != nil || h == nil || h.HeadHex != headHex(1) {
		t.Fatalf("anchor %+v %v, want head 1", h, err)
	}
	hist, err := r.History(context.Background(), testNode, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{node + "day=2026-10-01x/", node + "day=2026-13-01/", node + "day=9999/"}
	if hist.NewestDay != "2026-10-02" || strings.Join(hist.BadDayKeys, " ") != strings.Join(want, " ") {
		t.Fatalf("newest day %q, bad keys %q", hist.NewestDay, hist.BadDayKeys)
	}
	for _, tc := range []struct {
		p  string
		ok bool
	}{
		{"day=2026-10-01/", true},
		{"day=2026-10-01", false},
		{"day=2026-1-01/", false},
		{"day=2026-02-30/", false},
		{"day=2026-10-01x/", false},
		{"days=2026-10-01/", false},
	} {
		if got := isDayPrefix(tc.p); got != tc.ok {
			t.Errorf("isDayPrefix(%q) = %v, want %v", tc.p, got, tc.ok)
		}
	}
}

// TestReaderSkipsFutureDayFolders: a well-formed day folder far in the
// future (day=9999-12-31) would become the newest day and hide a silent
// node. The reader skips every day after tomorrow, by its own clock, and
// reports it. Tomorrow is kept: a node's clock may run a little ahead.
func TestReaderSkipsFutureDayFolders(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	d1 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	r.w.now = func() time.Time { return d1.Add(12 * time.Hour) }
	put := func(day time.Time, i int) {
		f.fake.SetClock(func() time.Time { return d1.Add(time.Duration(i) * time.Hour) })
		f.fake.Put(testBucket, HeadKey("witness/", testNode, day), []byte(fmt.Sprintf(`{"node_id":%q,"head_hex":%q}`, testNode, headHex(i))))
		f.fake.SetClock(nil)
	}
	put(d1, 1)
	put(d1.AddDate(0, 0, 1), 2) // tomorrow
	put(d1.AddDate(0, 0, 2), 3) // the day after
	put(time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC), 4)
	hist, err := r.History(context.Background(), testNode, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	node := NodePrefix("witness/", testNode)
	want := []string{node + "day=2026-10-03/", node + "day=9999-12-31/"}
	if hist.NewestDay != "2026-10-02" || strings.Join(hist.FutureDayKeys, " ") != strings.Join(want, " ") || len(hist.BadDayKeys) != 0 {
		t.Fatalf("newest day %q, future keys %q, bad keys %q", hist.NewestDay, hist.FutureDayKeys, hist.BadDayKeys)
	}
}

// TestReaderFutureDayIsByUTC: the reader's tomorrow is the UTC one, as
// the node's folders are. At 20:00 on 10-01 in UTC-8 it is 04:00 on 10-02
// in UTC, so 10-03 is tomorrow and kept; by the local date it would be the
// day after, and the node's newest day would be hidden.
func TestReaderFutureDayIsByUTC(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	r := newReader(f.w.api, testConfig(f.fake.URL).S3)
	r.w.now = func() time.Time { return time.Date(2026, 10, 1, 20, 0, 0, 0, time.FixedZone("UTC-8", -8*3600)) }
	d := time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		f.fake.Put(testBucket, HeadKey("witness/", testNode, d.AddDate(0, 0, i)), []byte(fmt.Sprintf(`{"node_id":%q,"head_hex":%q}`, testNode, headHex(i))))
	}
	hist, err := r.History(context.Background(), testNode, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{NodePrefix("witness/", testNode) + "day=2026-10-04/"}; hist.NewestDay != "2026-10-03" || !slices.Equal(hist.FutureDayKeys, want) {
		t.Fatalf("newest day %q, future keys %q; want 2026-10-03 and %q", hist.NewestDay, hist.FutureDayKeys, want)
	}
}

// TestReaderReadsHeadsOfSkippedFoldersAlone: a node whose only folders are
// skipped ones (after tomorrow, or naming no date) has no newest day, but
// their heads are still read. A forged head there must reach the verifier,
// where a head the chain does not hold fails the check.
func TestReaderReadsHeadsOfSkippedFoldersAlone(t *testing.T) {
	d1 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	node := NodePrefix("witness/", testNode)
	for _, tc := range []struct {
		name, folder string
		future, bad  []string
	}{
		{name: "after tomorrow", folder: "day=2026-10-06/", future: []string{node + "day=2026-10-06/"}},
		{name: "no date", folder: "day=2026-10-0x/", bad: []string{node + "day=2026-10-0x/"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, lockedCompliance)
			r := newReader(f.w.api, testConfig(f.fake.URL).S3)
			r.w.now = func() time.Time { return d1 }
			f.fake.Put(testBucket, node+tc.folder+headFile, []byte(fmt.Sprintf(`{"node_id":%q,"head_hex":%q}`, testNode, headHex(1))))
			hist, err := r.History(context.Background(), testNode, d1)
			if err != nil {
				t.Fatal(err)
			}
			if len(hist.Heads) != 1 || hist.Heads[0].HeadHex != headHex(1) || hist.NewestDay != "" ||
				!slices.Equal(hist.FutureDayKeys, tc.future) || !slices.Equal(hist.BadDayKeys, tc.bad) {
				t.Fatalf("heads %+v, newest day %q, future keys %q, bad keys %q", hist.Heads, hist.NewestDay, hist.FutureDayKeys, hist.BadDayKeys)
			}
		})
	}
}

// A listing that fails is an error for the anchor, not "no anchor".
func TestReaderAnchorListingFails(t *testing.T) {
	f := newFixture(t, lockedCompliance)
	r := newReader(failingNotes{s3API: f.w.api, list: true}, testConfig(f.fake.URL).S3)
	if h, _, err := r.Anchor(context.Background(), testNode, time.Now()); err == nil || h != nil {
		t.Fatalf("anchor %+v, err %v", h, err)
	}
}
