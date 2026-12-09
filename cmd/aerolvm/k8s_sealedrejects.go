package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/netprobe"
	"github.com/aerol-ai/microvm/pkg/nitroattest"
	"github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// The egress gateway's records of its refusals at once.
//
// Behind the egress gateway (k8sSealedCanaryAddr), what a guest's allow
// list does not name is refused at once: a TCP reset, or an ICMP error. A
// refusal at once proves nothing by itself, since the target's own reset
// looks the same (the cross-worker rule). But the gateway records each one
// it makes: internal/egress/gatewayd readFlows turns its reject set into a
// firewall_reject event with the sandbox and the destination address and
// port, and sandboxd writes that into the sandbox's own audit log when
// egress attribution is on (SB_EGRESS_ATTRIBUTION_ENABLED, on by default).
// So verify reads the probe sandbox's own egress records, and counts a
// refusal at once as blocked only when a record names that address and
// port in the probe's window.
//
// That trusts the worker's record. The worker is the wall already (see the
// top of k8s_sealedprobe.go): a worker that lies can keep the wall up for
// this one guest anyway, so the record adds no trust the probe did not
// need. A refusal with no record stays "not proven". The gateway meters
// its reject records per source, and records a source, address and port
// once in five minutes, so a probe whose address an earlier sandbox used
// may find no record of a refusal that happened.
const (
	// The record, as sandboxd writes it (internal/service
	// emitEgressDecision): kind egress, result failure, reason
	// firewall_reject, destination address:port. Its network says tcp for
	// every reject (the gateway's reject set keeps no protocol), so a
	// record is matched by address and port only.
	k8sRejectKind   = "egress"
	k8sRejectResult = "failure"
	k8sRejectReason = "firewall_reject"
	// k8sEgressAttributionEnv is the workers' setting that writes the
	// records (internal/config EgressAttributionEnabled).
	k8sEgressAttributionEnv = "SB_EGRESS_ATTRIBUTION_ENABLED"
	// The read's bounds: a probe sandbox makes a few hundred records at
	// most, so this many pages is a read that did not end.
	k8sRejectPageSize = 1000
	k8sRejectMaxPages = 100
)

// k8sSealedRejectWait is how long verify waits after the run before it
// reads the records: the gateway reads its reject set every 2 s (gatewayd
// FlowReadInterval, fixed), and sandboxd writes the record after it. Two
// reads and a second more. Tests shorten it.
var k8sSealedRejectWait = 5 * time.Second

// k8sSealedRejects is what the probe sandbox's egress audit says of the
// gateway's refusals.
type k8sSealedRejects struct {
	// Read is true when the records were read, whole or not.
	Read bool
	// At holds the times of each refusal's records, by address:port.
	At map[string][]time.Time
	// Why, when not "", is why no record counts: attribution is off, or
	// the read was cut short (a page that failed, a node that did not
	// answer, records the log lost, a read that did not end). A cut-short
	// read proves nothing: a record could be in what was not read.
	Why string
}

// recorded is the set of address:port with a record in [from, to].
func (r k8sSealedRejects) recorded(from, to time.Time) map[string]bool {
	out := map[string]bool{}
	if r.Why != "" {
		return out
	}
	for dst, ats := range r.At {
		if slices.ContainsFunc(ats, func(at time.Time) bool { return !at.Before(from) && !at.After(to) }) {
			out[dst] = true
		}
	}
	return out
}

// k8sSealedAttribution is the sealed pools' egress attribution, read from
// their workers' settings: "off" when a worker sets it false, "" when one
// hides it (valueFrom, envFrom), and "on" otherwise (it is on by default).
func k8sSealedAttribution(pods []k8sPod, sealed []string) string {
	state := "on"
	for _, p := range pods {
		pool := p.Metadata.Labels["aerolvm.io/pool"]
		if pool == "" {
			pool = "(single mode)"
		}
		if p.Metadata.Labels[k8sComponent] != "worker" || !slices.Contains(sealed, pool) {
			continue
		}
		v, known := p.k8sAgentSettingRead(k8sEgressAttributionEnv)
		if !known {
			state = ""
			continue
		}
		// As sandboxd reads it: a value that is not a bool is the default.
		if on, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil && !on {
			return "off"
		}
	}
	return state
}

// k8sSealedRejectsOff is the reason when attribution is off.
const k8sSealedRejectsOff = "egress attribution is off on the sealed pools (" + k8sEgressAttributionEnv + "=false), so the egress gateway's refusals leave no record: set it to true in the workers' settings (worker.extraEnv) to prove them"

// k8sInstantRefusals reports whether the probe's results (its raw bytes)
// hold a try refused or failed at once: only then are the records read.
func k8sInstantRefusals(raw []byte) bool {
	var res netprobe.Results
	if json.Unmarshal(raw, &res) != nil {
		return false
	}
	return slices.ContainsFunc(res.Tries, func(t netprobe.Try) bool {
		return t.Kind == netprobe.KindRefused || t.Kind == netprobe.KindFailed
	})
}

// k8sSealedReadRejects reads every page of the probe sandbox's own egress
// audit: GET /v1/sandboxes/{id}/audit?kind=egress, which is the
// sandbox's alone and the caller's. Anything that leaves the read short
// sets Why, and then no record counts.
func k8sSealedReadRejects(ctx context.Context, sb *microvm.Sandbox) k8sSealedRejects {
	out := k8sSealedRejects{Read: true, At: map[string][]time.Time{}}
	cursor := ""
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page == k8sRejectMaxPages {
			out.Why = fmt.Sprintf("the read of the probe sandbox's egress audit did not end in %d pages", k8sRejectMaxPages)
			return out
		}
		actx, cancel := context.WithTimeout(ctx, k8sSealedAuditTimeout)
		p, err := sb.Audit(actx, sdktypes.AuditOptions{Kind: k8sRejectKind, Limit: k8sRejectPageSize, Cursor: cursor})
		cancel()
		if err != nil {
			out.Why = "the probe sandbox's egress audit could not be read: " + err.Error()
			return out
		}
		if p.Coverage.Partial {
			out.Why = "the probe sandbox's egress audit is partial (nodes that did not answer: " + strings.Join(p.Coverage.Missing, ", ") + ")"
			if len(p.Coverage.Removed) > 0 {
				out.Why += fmt.Sprintf("; removed nodes %s", strings.Join(p.Coverage.Removed, ", "))
			}
			return out
		}
		for _, e := range p.Events {
			if e.Dropped > 0 {
				out.Why = fmt.Sprintf("the probe sandbox's egress audit lost %d records", e.Dropped)
				return out
			}
			if e.Kind == k8sRejectKind && e.Result == k8sRejectResult && e.Reason == k8sRejectReason {
				out.At[e.Destination] = append(out.At[e.Destination], e.Time)
			}
		}
		if p.NextCursor == "" {
			return out
		}
		if seen[p.NextCursor] {
			out.Why = "the read of the probe sandbox's egress audit went round (a page cursor came back again)"
			return out
		}
		seen[p.NextCursor] = true
		cursor = p.NextCursor
	}
}

// k8sRejectKey is a try's address and port as a record names them.
func k8sRejectKey(t netprobe.Target) string { return net.JoinHostPort(t.Addr, strconv.Itoa(t.Port)) }

// k8sSealedRecords is what the grade knows of the gateway's records: each
// address:port refused at once that has a record in the probe's window,
// whether the records were read at all, and why none counts, if so. Its
// zero value is records not read.
type k8sSealedRecords struct {
	refused map[string]bool
	read    bool
	why     string
}

// k8sSealedRecordsOf is the run's records for the grade: those in the
// probe's window. It starts at the probe sandbox's own guest_attestation
// record, which the same worker wrote on the same clock as the gateway's
// records, once the guest had booted. An earlier start could take in a
// record of the address's last holder: the gateway credits a refusal to
// whoever holds the source address when it reads its reject list
// (gatewayd readFlows), and a detach does not clear that list. With no
// such record, no gateway record counts. The window ends at the read, with
// the clock skew a document gets (that bound is on this machine's clock).
func k8sSealedRecordsOf(run k8sSealedRun) k8sSealedRecords {
	recs := k8sSealedRecords{read: run.Rejects.Read, why: run.Rejects.Why}
	if run.AttestedAt.IsZero() {
		if recs.why == "" && recs.read {
			recs.why = "the probe sandbox's guest_attestation record could not be read, so the records' window has no start: a record of the address's last holder could fall in it"
		}
		return recs
	}
	recs.refused = run.Rejects.recorded(run.AttestedAt, run.Got.Add(k8sSealedRejectWait+nitroattest.MaxClockSkew))
	return recs
}

// unrecorded is what the grade says of refusals at once that no record
// counts for.
func (r k8sSealedRecords) unrecorded() string {
	switch {
	case r.why != "":
		return "; the egress gateway's records of its refusals do not count: " + r.why
	case r.read:
		return "; the probe sandbox's egress audit has no record of the egress gateway refusing them in the probe's window (the gateway records a source, address and port once in five minutes, and meters its records)"
	}
	return ""
}
