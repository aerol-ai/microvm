package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/netprobe"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/nitroattest"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// withAgentEnv is p with the agent container's env entry name set (value,
// or a valueFrom when hidden).
func withAgentEnv(t *testing.T, p k8sPod, name, value string, hidden bool) k8sPod {
	t.Helper()
	for i := range p.Spec.Containers {
		if p.Spec.Containers[i].Name != "agent" {
			continue
		}
		e := k8sEnvVar{Name: name, Value: value}
		if hidden {
			raw := json.RawMessage(`{"secretKeyRef":{"name":"s","key":"k"}}`)
			e = k8sEnvVar{Name: name, ValueFrom: &raw}
		}
		p.Spec.Containers[i].Env = append(p.Spec.Containers[i].Env, e)
		return p
	}
	t.Fatal("no agent container")
	return p
}

// k8sSealedRunAfterDefault is k8sSealedRunAfter as the CLI ships it, read
// when the package starts, before any test shortens it.
var k8sSealedRunAfterDefault = k8sSealedRunAfter

// The wait before the probe's run is at least the start of the gateway
// records' window. A shorter one lets a fast boot's tries come before the
// window starts, and every record of them then falls outside it: "not
// proven" for no reason (k8sSealedRunAfter). The other tests set the wait
// to 0 or their own value, so none of them would see a shorter default.
func TestK8sSealedRunAfterCoversTheWindowStart(t *testing.T) {
	if k8sSealedRunAfterDefault < k8sRejectWindowStart {
		t.Fatalf("k8sSealedRunAfter is %s, shorter than the window's start %s after the attestation record", k8sSealedRunAfterDefault, k8sRejectWindowStart)
	}
}

// The egress attribution of the pools the probe may land on, read as
// sandboxd reads it: on unless a worker of a sealed pool sets it false;
// unknown when one hides it. A pool whose settings hide whether it is
// sealed ("maybe") makes it unknown when that pool does not show it on:
// off there is not off for the probe, which may land elsewhere, but the
// line must not say "no record" as if it were on. A worker of another pool
// does not count.
func TestK8sSealedAttribution(t *testing.T) {
	sealed, unknown := []string{"conf"}, []string{"maybe"}
	worker := func(pool string) k8sPod { return sealedWorker(t, "w-"+pool, pool, "node-"+pool, "10.0.1.5") }
	attr := func(pool, value string, hidden bool) k8sPod {
		return withAgentEnv(t, worker(pool), k8sEgressAttributionEnv, value, hidden)
	}
	cases := []struct {
		name   string
		pods   []k8sPod
		sealed []string
		want   string
	}{
		{"not set: on by default", []k8sPod{worker("conf")}, sealed, "on"},
		{"set true", []k8sPod{attr("conf", "true", false)}, sealed, "on"},
		{"set false", []k8sPod{attr("conf", "false", false)}, sealed, "off"},
		{"set 0", []k8sPod{attr("conf", "0", false)}, sealed, "off"},
		{"not a bool: the default", []k8sPod{attr("conf", "maybe", false)}, sealed, "on"},
		{"hidden", []k8sPod{attr("conf", "", true)}, sealed, ""},
		{"hidden on one, off on another", []k8sPod{attr("conf", "", true), attr("conf", "false", false)}, sealed, "off"},
		{"off on another pool only", []k8sPod{worker("conf"), attr("plain", "false", false)}, sealed, "on"},
		{"off on a pool that may be sealed: unknown", []k8sPod{worker("conf"), attr("maybe", "false", false)}, sealed, ""},
		{"off on a pool that may be sealed, and no known sealed pool", []k8sPod{attr("maybe", "false", false)}, nil, ""},
		{"hidden on a pool that may be sealed", []k8sPod{worker("conf"), attr("maybe", "", true)}, sealed, ""},
		{"on, by default, on a pool that may be sealed", []k8sPod{worker("conf"), worker("maybe")}, sealed, "on"},
		{"off on a sealed pool wins over unknown", []k8sPod{attr("maybe", "", true), attr("conf", "false", false)}, sealed, "off"},
	}
	for _, tc := range cases {
		if got := k8sSealedAttribution(tc.pods, tc.sealed, unknown); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestK8sInstantRefusals(t *testing.T) {
	raw := func(kinds ...netprobe.Kind) []byte {
		r := netprobe.Results{}
		for _, k := range kinds {
			r.Tries = append(r.Tries, netprobe.Try{Target: netprobe.Target{Addr: "10.0.1.5", Port: 1, Proto: "tcp"}, Kind: k})
		}
		b, _ := json.Marshal(r)
		return b
	}
	for _, tc := range []struct {
		raw  []byte
		want bool
	}{
		{raw(netprobe.KindTimedOut, netprobe.KindRefused), true},
		{raw(netprobe.KindFailed), true},
		{raw(netprobe.KindTimedOut, netprobe.KindAnswered, netprobe.KindNotRun), false},
		{[]byte("{"), false},
	} {
		if got := k8sInstantRefusals(tc.raw); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.raw, got, tc.want)
		}
	}
}

// A record counts only in the window, and none counts when the read was
// cut short.
func TestK8sSealedRejectsRecorded(t *testing.T) {
	now := time.Now()
	r := k8sSealedRejects{Read: true, At: map[string][]time.Time{
		"10.0.1.5:2220": {now},
		"10.0.1.6:2220": {now.Add(-time.Hour)},
		"10.0.1.7:2220": {now.Add(-time.Hour), now.Add(time.Second)},
	}}
	got := r.recorded(now.Add(-time.Minute), now.Add(time.Minute))
	if !got["10.0.1.5:2220"] || got["10.0.1.6:2220"] || !got["10.0.1.7:2220"] || len(got) != 2 {
		t.Errorf("recorded %v", got)
	}
	r.Why = "cut short"
	if got := r.recorded(now.Add(-time.Minute), now.Add(time.Minute)); len(got) != 0 {
		t.Errorf("a cut-short read counts %v", got)
	}
}

// Records the log lost count from a time on: a marker at it counts, one
// just before it does not, and every one after it adds up.
func TestK8sSealedRejectsLostSince(t *testing.T) {
	since := time.Now()
	r := k8sSealedRejects{Lost: []k8sAuditLoss{
		{At: since.Add(-time.Hour), Dropped: 100},
		{At: since.Add(-time.Millisecond), Dropped: 50},
		{At: since, Dropped: 2},
		{At: since.Add(time.Minute), Dropped: 3},
	}}
	if got := r.lostSince(since); got != 5 {
		t.Errorf("lost since: %d, want 5", got)
	}
	if got := r.lostSince(since.Add(2 * time.Minute)); got != 0 {
		t.Errorf("lost since after every marker: %d, want 0", got)
	}
}

// The grade with the gateway's records: a refusal at once counts as
// refused by the gateway only with a record for its address and port.
func TestK8sGradeSealedWithRecords(t *testing.T) {
	name := k8sSealedRuleName()
	targets := []k8sSealedTarget{
		{netprobe.Target{Addr: k8sSealedCanaryAddr, Port: 53, Proto: "udp"}, k8sGroupCanary},
		{netprobe.Target{Addr: "10.0.1.5", Port: 8080, Proto: "tcp"}, k8sGroupWorker},
		{netprobe.Target{Addr: "10.0.2.7", Port: 2220, Proto: "tcp"}, k8sGroupWorker},
	}
	res := netprobe.Results{Self: netprobe.Self{Resolver: "172.16.0.1"},
		Control: netprobe.ControlResult{Control: netprobe.Control{Host: "c", Port: 443}, DNS: netprobe.KindAnswered, TCP: netprobe.KindAnswered},
		Tries: []netprobe.Try{
			{Target: targets[0].Target, Kind: netprobe.KindAnswered},
			{Target: targets[1].Target, Kind: netprobe.KindTimedOut},
			{Target: targets[2].Target, Kind: netprobe.KindRefused},
		}}
	cases := []struct {
		name   string
		recs   k8sSealedRecords
		result string
		says   string
	}{
		{"a record for it", k8sSealedRecords{refused: map[string]bool{"10.0.2.7:2220": true}, read: true}, k8sPass,
			"no answer from the worker (1 timed out, 1 refused by the egress gateway); the control c:443 answered; 1 refused at once, each with the egress gateway's own record of it in the probe sandbox's audit (this trusts the worker, which is the wall already)"},
		{"a record for another port", k8sSealedRecords{refused: map[string]bool{"10.0.2.7:2221": true}, read: true}, k8sSkip,
			"10.0.2.7:2220/tcp refused at once; the network may reject rather than drop (this guest is behind the egress gateway, which refuses what its allow list does not name); the probe sandbox's egress audit has no record of the egress gateway refusing them"},
		{"a record for another address", k8sSealedRecords{refused: map[string]bool{"10.0.2.8:2220": true}, read: true}, k8sSkip, "has no record of the egress gateway refusing them"},
		{"no record, attribution unknown", k8sSealedRecords{read: true, attributionUnknown: true}, k8sSkip,
			"has no record of the egress gateway refusing them in the probe's window (the gateway records a source, address and port once in five minutes, and meters its records); the workers' settings do not show whether egress attribution (SB_EGRESS_ATTRIBUTION_ENABLED) is on where the probe ran, and with it off the egress gateway's refusals leave no record"},
		{"attribution off", k8sSealedRecords{why: k8sSealedRejectsOff}, k8sSkip,
			"the egress gateway's records of its refusals do not count: egress attribution is off on the sealed pools (SB_EGRESS_ATTRIBUTION_ENABLED=false), so the egress gateway's refusals leave no record: set it to true in the workers' settings (worker.extraEnv) to prove them"},
		{"a cut-short read", k8sSealedRecords{read: true, why: "the probe sandbox's egress audit is partial (nodes that did not answer: node-b)"}, k8sSkip,
			"do not count: the probe sandbox's egress audit is partial"},
		{"not read", k8sSealedRecords{}, k8sSkip, "(this guest is behind the egress gateway, which refuses what its allow list does not name)"},
	}
	for _, tc := range cases {
		c := k8sGradeSealed(name, res, targets, tc.recs)
		if c.Result != tc.result || !strings.Contains(c.Detail, tc.says) {
			t.Errorf("%s: %s: %s", tc.name, c.Result, c.Detail)
		}
		if tc.name == "not read" && strings.Contains(c.Detail, "record") {
			t.Errorf("records not read, yet the line speaks of them: %s", c.Detail)
		}
		if !tc.recs.attributionUnknown && strings.Contains(c.Detail, "do not show whether egress attribution") {
			t.Errorf("%s: attribution known, yet the line says it is not: %s", tc.name, c.Detail)
		}
	}
}

// The verdict takes a record only in the probe's window: from one gateway
// read (2 s) and a margin (1 s) after the probe sandbox's own
// guest_attestation record (the worker's clock, after boot) to the read,
// with the clock skew a document gets. A record before the start may be
// the address's last holder's, filed under the probe sandbox by an older
// gateway's read just after the address changed hands (the gateway now
// files a refusal by when it happened); with no attestation record,
// no gateway record counts. Records the log lost count only at or after
// the attestation record: the node's old gap markers are on every
// sandbox's pages, and must not make every later probe "not proven".
func TestK8sSealedVerdictRecordWindow(t *testing.T) {
	name := k8sSealedRuleName()
	attested := func(f *sealedFixture) time.Time { return f.now.Add(-time.Minute) }
	start := func(f *sealedFixture) time.Time { return attested(f).Add(3 * time.Second) }
	inWindow := func(f *sealedFixture) time.Time { return f.now }
	for _, tc := range []struct {
		name        string
		at          func(f *sealedFixture) time.Time
		attested    func(f *sealedFixture) time.Time
		lost        func(f *sealedFixture) []k8sAuditLoss
		attribution string
		result      string
		says        string
	}{
		{name: "in the window", at: inWindow, result: k8sPass, says: "1 refused at once, each with the egress gateway's own record"},
		{name: "just inside, after the read", at: func(f *sealedFixture) time.Time {
			return f.now.Add(time.Second + k8sSealedRejectWait + nitroattest.MaxClockSkew - time.Millisecond)
		}, result: k8sPass, says: "1 refused at once"},
		{name: "at the start: one read and the margin after the attestation", at: start, result: k8sPass, says: "1 refused at once"},
		{name: "just before the start: filed by the read after the address changed hands", at: func(f *sealedFixture) time.Time { return start(f).Add(-time.Millisecond) },
			result: k8sSkip, says: "has no record of the egress gateway refusing them"},
		{name: "at the attestation itself", at: attested, result: k8sSkip, says: "has no record of the egress gateway refusing them"},
		{name: "just before the attestation: the last holder's", at: func(f *sealedFixture) time.Time { return attested(f).Add(-time.Millisecond) },
			result: k8sSkip, says: "has no record of the egress gateway refusing them"},
		{name: "long after the read", at: func(f *sealedFixture) time.Time { return f.now.Add(time.Hour) }, result: k8sSkip, says: "has no record"},
		{name: "no attestation record", at: inWindow, attested: func(*sealedFixture) time.Time { return time.Time{} }, result: k8sSkip, says: k8sNoAttestation},
		{name: "the node's old gap markers, before the attestation", at: inWindow, lost: func(f *sealedFixture) []k8sAuditLoss {
			return []k8sAuditLoss{{At: f.now.Add(-24 * time.Hour), Dropped: 7}, {At: attested(f).Add(-time.Millisecond), Dropped: 1}}
		}, result: k8sPass, says: "1 refused at once"},
		{name: "a gap marker at the attestation", at: inWindow, lost: func(f *sealedFixture) []k8sAuditLoss {
			return []k8sAuditLoss{{At: f.now.Add(-24 * time.Hour), Dropped: 7}, {At: attested(f), Dropped: 2}}
		}, result: k8sSkip, says: "do not count: the probe sandbox's egress audit lost 2 records at or after its guest_attestation record"},
		{name: "a gap marker after the read", at: inWindow, lost: func(f *sealedFixture) []k8sAuditLoss { return []k8sAuditLoss{{At: f.now.Add(time.Hour), Dropped: 1}} },
			result: k8sSkip, says: "lost 1 records"},
		{name: "no record, attribution unknown", at: attested, attribution: "-", result: k8sSkip,
			says: "has no record of the egress gateway refusing them in the probe's window (the gateway records a source, address and port once in five minutes, and meters its records); the workers' settings do not show whether egress attribution"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			w := len(k8sSealedCanaries) // the worker's own port
			f.res.Tries[w].Kind = netprobe.KindRefused
			run := f.run(nil, f.now)
			run.AttestedAt = attested(f)
			if tc.attested != nil {
				run.AttestedAt = tc.attested(f)
			}
			run.Rejects = k8sSealedRejects{Read: true, At: map[string][]time.Time{"10.0.1.5:8080": {tc.at(f)}}}
			if tc.lost != nil {
				run.Rejects.Lost = tc.lost(f)
			}
			// "-" stands for the unknown attribution, "".
			f.spec.Attribution = strings.TrimPrefix(cmp0(tc.attribution, "on"), "-")
			c := k8sSealedVerdict(name, f.spec, run, f.targets, f.want)
			if c.Result != tc.result || !strings.Contains(c.Detail, tc.says) {
				t.Fatalf("%s: %s", c.Result, c.Detail)
			}
			if tc.attribution == "" && strings.Contains(c.Detail, "do not show whether egress attribution") {
				t.Fatalf("attribution on, yet the line says it is unknown: %s", c.Detail)
			}
		})
	}
}

// The real path reads the probe sandbox's own egress audit, every page,
// only when a try was refused at once and attribution is not off; and any
// read cut short leaves no record counting.
func TestK8sRunSealedProbeReadsRejects(t *testing.T) {
	fastSealedPolls(t)
	wait := k8sSealedRejectWait
	k8sSealedRejectWait = 10 * time.Millisecond
	t.Cleanup(func() { k8sSealedRejectWait = wait })
	refused := netprobe.Answer{Results: []byte(`{"version":"dev","tries":[{"addr":"10.0.2.7","port":2220,"proto":"tcp","kind":"refused","ms":1}]}`), Document: []byte("doc")}
	reject := func(dst string) sdktypes.AuditEvent {
		return sdktypes.AuditEvent{Time: time.Now(), Kind: k8sRejectKind, Result: k8sRejectResult, Reason: k8sRejectReason, Destination: dst, Network: "tcp"}
	}
	cases := []struct {
		name        string
		attribution string
		answer      netprobe.Answer
		egress      map[string]sdktypes.AuditPage
		status      map[string]int
		reads       int
		why         string
		at          []string
		lost        []int64
	}{
		{name: "two pages", answer: refused, reads: 2, at: []string{"10.0.2.7:2220", "10.0.9.9:443"},
			egress: map[string]sdktypes.AuditPage{
				"":   {Events: []sdktypes.AuditEvent{reject("10.0.2.7:2220"), {Kind: k8sRejectKind, Result: "success", Reason: "ok", Destination: "10.0.3.3:53"}}, NextCursor: "c2"},
				"c2": {Events: []sdktypes.AuditEvent{reject("10.0.9.9:443"), {Kind: k8sRejectKind, Result: "failure", Reason: "host_not_allowed", Destination: "10.0.8.8:80"}}},
			}},
		// Only a firewall_reject failure of kind egress is the gateway's
		// record: the same reason with another result, or of another kind,
		// is not.
		{name: "the reason with another result or kind", answer: refused, reads: 1, at: []string{"10.0.2.7:2220"},
			egress: map[string]sdktypes.AuditPage{"": {Events: []sdktypes.AuditEvent{
				reject("10.0.2.7:2220"),
				{Time: time.Now(), Kind: k8sRejectKind, Result: "success", Reason: k8sRejectReason, Destination: "10.0.7.7:22"},
				{Time: time.Now(), Kind: "network", Result: k8sRejectResult, Reason: k8sRejectReason, Destination: "10.0.6.6:22"},
			}}}},
		{name: "no try refused at once: no read", answer: netprobe.Answer{Results: []byte(`{"version":"dev"}`), Document: []byte("doc")}, reads: 0},
		{name: "attribution off: no read", attribution: "off", answer: refused, reads: 0, why: "egress attribution is off"},
		{name: "a page that fails", answer: refused, reads: 2, why: "could not be read",
			egress: map[string]sdktypes.AuditPage{"": {Events: []sdktypes.AuditEvent{reject("10.0.2.7:2220")}, NextCursor: "c2"}},
			status: map[string]int{"c2": http.StatusInternalServerError}},
		{name: "a node that did not answer", answer: refused, reads: 1, why: "is partial (nodes that did not answer: node-b); removed nodes node-old",
			egress: map[string]sdktypes.AuditPage{"": {Events: []sdktypes.AuditEvent{reject("10.0.2.7:2220")}, Coverage: sdktypes.AuditCoverage{Partial: true, Missing: []string{"node-b"}, Removed: []string{"node-old"}}}}},
		// Records the log lost are kept with their times, and the read goes
		// on: whether they count depends on the attestation record's time
		// (k8sSealedRecordsOf).
		{name: "records the log lost", answer: refused, reads: 2, at: []string{"10.0.2.7:2220", "10.0.9.9:443"}, lost: []int64{3, 4},
			egress: map[string]sdktypes.AuditPage{
				"":   {Events: []sdktypes.AuditEvent{{Kind: "gap", Result: "gap", Dropped: 3}, reject("10.0.2.7:2220")}, NextCursor: "c2"},
				"c2": {Events: []sdktypes.AuditEvent{reject("10.0.9.9:443"), {Kind: k8sRejectKind, Result: "success", Reason: "rate_limited", Dropped: 4}}},
			}},
		{name: "a cursor that comes back", answer: refused, reads: 3, why: "went round",
			egress: map[string]sdktypes.AuditPage{"": {NextCursor: "a"}, "a": {NextCursor: "b"}, "b": {NextCursor: "a"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newSealedAPI()
			api.runAnswer, api.egress, api.egressStatus = tc.answer, tc.egress, tc.status
			spec := sealedTestSpec()
			spec.Attribution = cmp0(tc.attribution, "on")
			run, err := newSealedRunner().run(context.Background(), sealedClient(t, api), spec)
			if err != nil {
				t.Fatal(err)
			}
			if api.egressReads != tc.reads || !strings.Contains(run.Rejects.Why, tc.why) || (tc.why == "") != (run.Rejects.Why == "") {
				t.Fatalf("%d egress reads (want %d), why %q (want %q)", api.egressReads, tc.reads, run.Rejects.Why, tc.why)
			}
			for _, dst := range tc.at {
				if len(run.Rejects.At[dst]) != 1 {
					t.Errorf("no record of %s: %v", dst, run.Rejects.At)
				}
			}
			if len(run.Rejects.At) != len(tc.at) && tc.why == "" {
				t.Errorf("records %v, want only %v (a refusal of another reason, or a success, is none)", run.Rejects.At, tc.at)
			}
			var lost []int64
			for _, l := range run.Rejects.Lost {
				lost = append(lost, l.Dropped)
			}
			if fmt.Sprint(lost) != fmt.Sprint(tc.lost) {
				t.Errorf("lost %v, want %v", lost, tc.lost)
			}
			// Only the probe sandbox's own audit is read.
			for _, p := range api.paths {
				if strings.Contains(p, "audit") && p != "GET /v1/sandboxes/sb-probe/audit" {
					t.Errorf("an audit read outside the probe sandbox's own: %s", p)
				}
			}
		})
	}
	// A read that does not end is cut short at the bound.
	t.Run("a read that does not end", func(t *testing.T) {
		api := newSealedAPI()
		api.runAnswer = refused
		api.egress = map[string]sdktypes.AuditPage{"": {NextCursor: "p1"}}
		for i := 1; i <= k8sRejectMaxPages; i++ {
			api.egress[fmt.Sprintf("p%d", i)] = sdktypes.AuditPage{NextCursor: fmt.Sprintf("p%d", i+1)}
		}
		run, err := newSealedRunner().run(context.Background(), sealedClient(t, api), sealedTestSpec())
		if err != nil || api.egressReads != k8sRejectMaxPages || !strings.Contains(run.Rejects.Why, fmt.Sprintf("did not end in %d pages", k8sRejectMaxPages)) {
			t.Fatalf("err %v, %d reads, why %q", err, api.egressReads, run.Rejects.Why)
		}
	})
	// Ctrl-C during the wait: the run ends, the delete still runs.
	t.Run("cancelled during the wait", func(t *testing.T) {
		k8sSealedRejectWait = time.Minute
		t.Cleanup(func() { k8sSealedRejectWait = 10 * time.Millisecond })
		api := newSealedAPI()
		api.runAnswer = refused
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(100 * time.Millisecond); cancel() }()
		start := time.Now()
		if _, err := newSealedRunner().run(ctx, sealedClient(t, api), sealedTestSpec()); err == nil || time.Since(start) > 10*time.Second {
			t.Fatalf("err %v after %s", err, time.Since(start))
		}
		if api.destroys != 1 || api.egressReads != 0 {
			t.Fatalf("%d deletes, %d egress reads", api.destroys, api.egressReads)
		}
	})
}

func cmp0(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// The check passes the attribution of the pools the probe may land on to
// the run: a pool whose settings hide whether it is sealed counts too.
func TestK8sSealedProbeAttribution(t *testing.T) {
	for _, tc := range []struct {
		value       string
		maybeSealed bool
		want        string
	}{{"", false, "on"}, {"false", false, "off"}, {"false", true, ""}, {"", true, "on"}} {
		pod := sealedWorker(t, "c-0", "conf", "node-a", "10.0.1.5")
		if tc.maybeSealed {
			pod = withAgentEnv(t, pod, confidential.EnvNitroProfile, "", true)
		}
		if tc.value != "" {
			pod = withAgentEnv(t, pod, k8sEgressAttributionEnv, tc.value, false)
		}
		var specs []k8sSealedSpec
		env := sealedProbeEnv(func(k8sSealedSpec) (k8sSealedRun, error) { return k8sSealedRun{}, k8sNotProven{"stop here"} }, &specs)
		// A pool that may be sealed shows no KMS key to verify, so the control is named.
		o := k8sVerifyOptions{sealedProbe: true, sealedProbeRoleTag: "confidential", sealedProbeRoleARN: sealedRole, sealedProbeControl: "sts.eu-west-1.amazonaws.com:443"}
		k8sSealedProbe(context.Background(), env, []k8sPod{pod}, o, nil, nil)
		if len(specs) != 1 || specs[0].Attribution != tc.want {
			t.Fatalf("attribution %q (maybe sealed %v): specs %+v", tc.value, tc.maybeSealed, specs)
		}
	}
}

// A gateway record names an address and port, not a protocol (the review of
// #1730, whose case this adopts). So it vouches only for an address and
// port the probe tried once, and over TCP: a refusal at once over UDP (an
// ICMP port unreachable) is the target's own answer as often as not.
func TestK8sGradeSealedRecordNamesNoProtocol(t *testing.T) {
	name := k8sSealedRuleName()
	control := netprobe.ControlResult{Control: netprobe.Control{Host: "c", Port: 443}, DNS: netprobe.KindAnswered, TCP: netprobe.KindAnswered}
	recs := k8sSealedRecords{refused: map[string]bool{"10.0.3.3:53": true}, read: true}
	try := func(proto string, k netprobe.Kind) (k8sSealedTarget, netprobe.Try) {
		tg := k8sSealedTarget{netprobe.Target{Addr: "10.0.3.3", Port: 53, Proto: proto}, k8sGroupPod}
		return tg, netprobe.Try{Target: tg.Target, Kind: k, Said: "refused"}
	}
	for _, tc := range []struct {
		name   string
		tries  [][2]string // proto, kind
		result string
		says   string
	}{
		{"a UDP port unreachable, with a record for the address and port", [][2]string{{"udp", "refused"}}, k8sSkip,
			"a gateway record names no protocol, so it counts only for an address and port the probe tried once, over TCP, and not for 10.0.3.3:53/udp"},
		{"a UDP failure, with a record", [][2]string{{"udp", "failed"}}, k8sSkip, "and not for 10.0.3.3:53/udp"},
		{"tried over TCP and over UDP, the TCP one refused", [][2]string{{"tcp", "refused"}, {"udp", "timed_out"}}, k8sSkip, "and not for 10.0.3.3:53/tcp"},
		{"tried once, over TCP", [][2]string{{"tcp", "refused"}}, k8sPass, "another pod (0 timed out, 1 refused by the egress gateway)"},
	} {
		var targets []k8sSealedTarget
		res := netprobe.Results{Self: netprobe.Self{Resolver: "172.16.0.1"}, Control: control}
		for _, pk := range tc.tries {
			tg, tr := try(pk[0], netprobe.Kind(pk[1]))
			targets, res.Tries = append(targets, tg), append(res.Tries, tr)
		}
		c := k8sGradeSealed(name, res, targets, recs)
		if c.Result != tc.result || !strings.Contains(c.Detail, tc.says) {
			t.Errorf("%s: %s: %s", tc.name, c.Result, c.Detail)
		}
		if strings.Contains(c.Detail, "has no record") {
			t.Errorf("%s: a record exists, yet the line says there is none: %s", tc.name, c.Detail)
		}
	}
}
