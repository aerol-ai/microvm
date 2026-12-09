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

// The sealed pools' egress attribution, read as sandboxd reads it: on
// unless a worker of a sealed pool sets it false; unknown when one hides
// it. A worker of another pool does not count.
func TestK8sSealedAttribution(t *testing.T) {
	sealed := []string{"conf"}
	worker := func(pool string) k8sPod { return sealedWorker(t, "w-"+pool, pool, "node-"+pool, "10.0.1.5") }
	cases := []struct {
		name string
		pods []k8sPod
		want string
	}{
		{"not set: on by default", []k8sPod{worker("conf")}, "on"},
		{"set true", []k8sPod{withAgentEnv(t, worker("conf"), k8sEgressAttributionEnv, "true", false)}, "on"},
		{"set false", []k8sPod{withAgentEnv(t, worker("conf"), k8sEgressAttributionEnv, "false", false)}, "off"},
		{"set 0", []k8sPod{withAgentEnv(t, worker("conf"), k8sEgressAttributionEnv, "0", false)}, "off"},
		{"not a bool: the default", []k8sPod{withAgentEnv(t, worker("conf"), k8sEgressAttributionEnv, "maybe", false)}, "on"},
		{"hidden", []k8sPod{withAgentEnv(t, worker("conf"), k8sEgressAttributionEnv, "", true)}, ""},
		{"hidden on one, off on another", []k8sPod{withAgentEnv(t, worker("conf"), k8sEgressAttributionEnv, "", true), withAgentEnv(t, worker("conf"), k8sEgressAttributionEnv, "false", false)}, "off"},
		{"off on another pool only", []k8sPod{worker("conf"), withAgentEnv(t, worker("plain"), k8sEgressAttributionEnv, "false", false)}, "on"},
	}
	for _, tc := range cases {
		if got := k8sSealedAttribution(tc.pods, sealed); got != tc.want {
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
	}
}

// The verdict takes a record only in the probe's window: from the probe
// sandbox's own guest_attestation record (the worker's clock, after boot)
// to the read, with the clock skew a document gets. A record before the
// attestation may be the address's last holder's; with no attestation
// record, no gateway record counts.
func TestK8sSealedVerdictRecordWindow(t *testing.T) {
	name := k8sSealedRuleName()
	attested := func(f *sealedFixture) time.Time { return f.now.Add(-time.Minute) }
	for _, tc := range []struct {
		name     string
		at       func(f *sealedFixture) time.Time
		attested func(f *sealedFixture) time.Time
		result   string
		says     string
	}{
		{"in the window", func(f *sealedFixture) time.Time { return f.now }, attested, k8sPass, "1 refused at once, each with the egress gateway's own record"},
		{"just inside, after the read", func(f *sealedFixture) time.Time {
			return f.now.Add(time.Second + k8sSealedRejectWait + nitroattest.MaxClockSkew - time.Millisecond)
		}, attested, k8sPass, "1 refused at once"},
		{"at the attestation", attested, attested, k8sPass, "1 refused at once"},
		{"just before the attestation: the last holder's", func(f *sealedFixture) time.Time { return attested(f).Add(-time.Millisecond) }, attested, k8sSkip, "has no record of the egress gateway refusing them"},
		{"long after the read", func(f *sealedFixture) time.Time { return f.now.Add(time.Hour) }, attested, k8sSkip, "has no record"},
		{"no attestation record", func(f *sealedFixture) time.Time { return f.now }, func(*sealedFixture) time.Time { return time.Time{} }, k8sSkip,
			"the probe sandbox's guest_attestation record could not be read, so the records' window has no start"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			w := len(k8sSealedCanaries) // the worker's own port
			f.res.Tries[w].Kind = netprobe.KindRefused
			run := f.run(nil, f.now)
			run.AttestedAt = tc.attested(f)
			run.Rejects = k8sSealedRejects{Read: true, At: map[string][]time.Time{"10.0.1.5:8080": {tc.at(f)}}}
			c := k8sSealedVerdict(name, f.spec, run, f.targets, f.want)
			if c.Result != tc.result || !strings.Contains(c.Detail, tc.says) {
				t.Fatalf("%s: %s", c.Result, c.Detail)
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
	}{
		{name: "two pages", answer: refused, reads: 2, at: []string{"10.0.2.7:2220", "10.0.9.9:443"},
			egress: map[string]sdktypes.AuditPage{
				"":   {Events: []sdktypes.AuditEvent{reject("10.0.2.7:2220"), {Kind: k8sRejectKind, Result: "success", Reason: "ok", Destination: "10.0.3.3:53"}}, NextCursor: "c2"},
				"c2": {Events: []sdktypes.AuditEvent{reject("10.0.9.9:443"), {Kind: k8sRejectKind, Result: "failure", Reason: "host_not_allowed", Destination: "10.0.8.8:80"}}},
			}},
		{name: "no try refused at once: no read", answer: netprobe.Answer{Results: []byte(`{"version":"dev"}`), Document: []byte("doc")}, reads: 0},
		{name: "attribution off: no read", attribution: "off", answer: refused, reads: 0, why: "egress attribution is off"},
		{name: "a page that fails", answer: refused, reads: 2, why: "could not be read",
			egress: map[string]sdktypes.AuditPage{"": {Events: []sdktypes.AuditEvent{reject("10.0.2.7:2220")}, NextCursor: "c2"}},
			status: map[string]int{"c2": http.StatusInternalServerError}},
		{name: "a node that did not answer", answer: refused, reads: 1, why: "is partial (nodes that did not answer: node-b); removed nodes node-old",
			egress: map[string]sdktypes.AuditPage{"": {Events: []sdktypes.AuditEvent{reject("10.0.2.7:2220")}, Coverage: sdktypes.AuditCoverage{Partial: true, Missing: []string{"node-b"}, Removed: []string{"node-old"}}}}},
		{name: "records the log lost", answer: refused, reads: 1, why: "lost 3 records",
			egress: map[string]sdktypes.AuditPage{"": {Events: []sdktypes.AuditEvent{reject("10.0.2.7:2220"), {Kind: "gap", Dropped: 3}}}}},
		{name: "a cursor that comes back", answer: refused, reads: 3, why: "went round",
			egress: map[string]sdktypes.AuditPage{"": {NextCursor: "a"}, "a": {NextCursor: "b"}, "b": {NextCursor: "a"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newSealedAPI()
			api.runAnswer, api.egress, api.egressStatus = tc.answer, tc.egress, tc.status
			spec := sealedTestSpec()
			spec.Attribution = cmp0(tc.attribution, "on")
			run, err := k8sRunSealedProbe(context.Background(), sealedClient(t, api), spec, func(string, ...any) {})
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
		run, err := k8sRunSealedProbe(context.Background(), sealedClient(t, api), sealedTestSpec(), func(string, ...any) {})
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
		if _, err := k8sRunSealedProbe(ctx, sealedClient(t, api), sealedTestSpec(), func(string, ...any) {}); err == nil || time.Since(start) > 10*time.Second {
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

// The check passes the sealed pools' attribution to the run.
func TestK8sSealedProbeAttribution(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  string
	}{{"", "on"}, {"false", "off"}} {
		pod := sealedWorker(t, "c-0", "conf", "node-a", "10.0.1.5")
		if tc.value != "" {
			pod = withAgentEnv(t, pod, k8sEgressAttributionEnv, tc.value, false)
		}
		var specs []k8sSealedSpec
		env := sealedProbeEnv(func(k8sSealedSpec) (k8sSealedRun, error) { return k8sSealedRun{}, k8sNotProven{"stop here"} }, &specs)
		o := k8sVerifyOptions{sealedProbe: true, sealedProbeRoleTag: "confidential", sealedProbeRoleARN: sealedRole}
		k8sSealedProbe(context.Background(), env, []k8sPod{pod}, o, nil, nil)
		if len(specs) != 1 || specs[0].Attribution != tc.want {
			t.Fatalf("attribution %q: specs %+v", tc.value, specs)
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
