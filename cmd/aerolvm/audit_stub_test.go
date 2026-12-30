package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/auditwitness"
	"github.com/aerol-ai/microvm/pkg/auditwitness/s3fake"
)

// audit verify proves each retention stub against the witness (#2666): a
// head stored before the retention cutoff after it proves it, and nothing
// else outside a pinned move does. It reads the retention anchor too, and
// never trusts one stored after its day.
func TestAuditVerifyProvesStubs(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Minute)
	since := start.Add(6 * time.Hour)
	// With a retention of 12h the cutoff is now-12h: records 0 to about 215
	// are older, and so are the heads on them.
	const retention = "12h"
	for _, tc := range []struct {
		name   string
		stub   int // the record cut to a stub; 0 for none
		setup  func(fake *s3fake.Server, n *auditNode)
		code   int
		result auditlog.Result
		want   string
	}{
		{name: "an honest stub that an old head proves", stub: 100, code: exitOK, result: auditlog.ResultPass},
		{name: "a stub that no old head proves", stub: 250, code: exitIncomplete, result: auditlog.ResultIncomplete,
			want: "not proven to be retention's: node-a-250 at place 251"},
		{
			name: "the anchor's key was written again after its day",
			setup: func(fake *s3fake.Server, n *auditNode) {
				// The verifier's anchor day, and the next one in case the
				// clock crosses midnight before the run reads it.
				day := auditlog.AnchorDayFor(time.Now().UTC().Add(-12 * time.Hour))
				for _, d := range []time.Time{day, day.AddDate(0, 0, 1)} {
					late := time.Now().UTC().Add(-time.Hour)
					fake.SetClock(func() time.Time { return late })
					body, _ := json.Marshal(auditwitness.HeadRecord{NodeID: n.id, HeadHex: n.evs[9].EventHash, Observed: late})
					fake.Put("witness", auditwitness.HeadKey("witness/", n.id, d), body)
					fake.SetClock(nil)
				}
			},
			want: "after that day ended",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := auditFake(t)
			n := newAuditNode("node-a", start, 270)
			if tc.stub > 0 {
				// The batches hold slices of evs, so they export the stub.
				n.evs[tc.stub] = auditlog.RedactForRetention(n.evs[tc.stub])
			}
			n.publish(fake, 0)
			if tc.setup != nil {
				tc.setup(fake, n)
			}
			h := newHarness(t)
			code := h.run(verifyArgs(fake, since, "--export", "s3://audit/audit", "--retention", retention, "--json")...)
			var rep auditReport
			h.jsonOut(&rep)
			if tc.result != "" && (code != tc.code || rep.Result != tc.result) {
				t.Fatalf("exit %d result %s, want %d %s\nstdout: %s\nstderr: %s", code, rep.Result, tc.code, tc.result, h.stdout.String(), h.stderr.String())
			}
			if tc.result == "" && (rep.Result == auditlog.ResultPass || len(rep.Nodes) != 1 || !rep.Nodes[0].AnchorRewritten) {
				t.Fatalf("a rewritten anchor: exit %d result %s\nstdout: %s", code, rep.Result, h.stdout.String())
			}
			if tc.want != "" && !strings.Contains(h.stdout.String(), tc.want) {
				t.Fatalf("report does not say %q: %s", tc.want, h.stdout.String())
			}
		})
	}
}
