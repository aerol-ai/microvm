package main

import (
	"cmp"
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
// port in the probe's window (k8sSealedRecordsOf).
//
// That trusts the worker's record. The worker is the wall already (see the
// top of k8s_sealedprobe.go): a worker that lies can keep the wall up for
// this one guest anyway, so the record adds no trust the probe did not
// need. A refusal with no record stays "not proven". The gateway meters
// its reject records per source, records a source, address and port once
// in five minutes for each sandbox, and files a refusal it can't surely
// place under no sandbox, so the probe may find no record of a refusal
// that happened. The other way round, k8sSealedRecordsOf says why a record
// in the probe's window is the probe sandbox's own.
const (
	// The record, as sandboxd writes it (internal/service
	// emitEgressDecision): kind egress, result failure, reason
	// firewall_reject, destination address:port. Its network says tcp for
	// every reject (the gateway's reject set keeps no protocol), so a
	// record is matched by address and port only.
	k8sRejectKind   = "egress"
	k8sRejectResult = "failure"
	k8sRejectReason = "firewall_reject"
	// k8sAttestKind is the audit kind of the guest's attestation records,
	// and k8sAttestResult and k8sAttestReason a verified one's.
	k8sAttestKind   = "guest_attestation"
	k8sAttestResult = "success"
	k8sAttestReason = "verified"
	// k8sEgressAttributionEnv is the workers' setting that writes the
	// records (internal/config EgressAttributionEnabled).
	k8sEgressAttributionEnv = "SB_EGRESS_ATTRIBUTION_ENABLED"
	// The read's bounds: a probe sandbox makes a few hundred records at
	// most, so this many pages is a read that did not end. Gap markers are
	// on every sandbox's pages (see k8sSealedRejects.Lost), so a node with
	// many has more pages, not a cut-short read.
	k8sRejectPageSize = 1000
	k8sRejectMaxPages = 100
	// k8sRejectReadInterval is how often the egress gateway reads its
	// reject set (gatewayd FlowReadInterval, fixed), and
	// k8sRejectWindowMargin the slack on one read: a tick that runs late,
	// and sandboxd's write of the record it sends.
	k8sRejectReadInterval = 2 * time.Second
	k8sRejectWindowMargin = time.Second
	// k8sRejectWindowStart is how long after the probe sandbox's
	// attestation record the window starts (k8sSealedRecordsOf).
	k8sRejectWindowStart = k8sRejectReadInterval + k8sRejectWindowMargin
)

// k8sSealedRunAfter is how long after the create returns verify waits
// before it asks for the run, on this machine's clock; most of it passes
// in the expose and the wait for the program. Without it a fast boot sends
// the probe's tries inside the window's first k8sRejectWindowStart, and
// the gateway's records of them fall before the start: "not proven" for no
// reason. The attestation record is written inside the create, before it
// returns (the Firecracker driver's measured boot), and the gateway's
// records are stamped by the same worker's sandboxd, so the run's tries
// come at least this long after the attestation record on the worker's
// clock too, whatever the offset between this machine's clock and the
// worker's. Tests shorten it.
var k8sSealedRunAfter = k8sRejectWindowStart

// k8sSealedRejectWait is how long verify waits after the run before it
// reads the records: the gateway reads its reject set every
// k8sRejectReadInterval, and sandboxd writes the record after it. Two
// reads and the margin. Tests shorten it.
var k8sSealedRejectWait = 2*k8sRejectReadInterval + k8sRejectWindowMargin

// k8sSealedRejects is what the probe sandbox's egress audit says of the
// gateway's refusals.
type k8sSealedRejects struct {
	// Read is true when the records were read, whole or not.
	Read bool
	// At holds the times of each refusal's records, by address:port.
	At map[string][]time.Time
	// Lost holds the records that say the log lost records: gap markers,
	// and the markers of records the sandbox's budget refused. Gap markers
	// are filed under no sandbox, so every sandbox's pages show every one
	// of them on the node, however old; only those at or after the probe
	// sandbox's attestation record count (k8sSealedRecordsOf).
	Lost []k8sAuditLoss
	// Why, when not "", is why no record counts: attribution is off, or
	// the read was cut short (a page that failed, a node that did not
	// answer, a read that did not end). A cut-short read proves nothing: a
	// record could be in what was not read.
	Why string
}

// k8sAuditLoss is one record of records the log lost: its time, and how
// many.
type k8sAuditLoss struct {
	At      time.Time
	Dropped int64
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

// lostSince is how many records the log lost at or after since. A marker
// is written after the records it stands for, on the clock of the node
// that lost them, and the probe sandbox's records are its own worker's:
// so a marker from before the worker's attestation record stands for none
// in the probe's window, and one at or after it may.
func (r k8sSealedRejects) lostSince(since time.Time) int64 {
	var n int64
	for _, l := range r.Lost {
		if !l.At.Before(since) {
			n += l.Dropped
		}
	}
	return n
}

// k8sSealedAttribution is the egress attribution of the pools the probe
// may land on, read from their workers' settings: "off" when a worker of a
// sealed pool sets it false; "" (unknown) when a worker of a sealed pool
// hides it (valueFrom, envFrom), or when a worker of a pool whose settings
// do not show whether it is sealed (k8sSealedPoolsFor's unknown) does not
// show it on; and "on" otherwise (it is on by default). Such a pool that
// sets it false is unknown, not off: the probe may land on another pool.
func k8sSealedAttribution(pods []k8sPod, sealed, unknown []string) string {
	state := "on"
	for _, p := range pods {
		pool := cmp.Or(p.Metadata.Labels["aerolvm.io/pool"], "(single mode)")
		isSealed, maybe := slices.Contains(sealed, pool), slices.Contains(unknown, pool)
		if p.Metadata.Labels[k8sComponent] != "worker" || (!isSealed && !maybe) {
			continue
		}
		v, known := p.k8sAgentSettingRead(k8sEgressAttributionEnv)
		// As sandboxd reads it: a value that is not a bool is the default.
		on, err := strconv.ParseBool(strings.TrimSpace(v))
		switch off := known && err == nil && !on; {
		case off && isSealed:
			return "off"
		case off || !known:
			state = ""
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

// k8sSealedAuditPages reads every page of the probe sandbox's own audit
// records of one kind (GET /v1/sandboxes/{id}/audit?kind=..., which is the
// sandbox's alone and the caller's), oldest first, and hands each record
// to each, a partial page's too. It returns why the read was cut short,
// or "" when it was read whole: a page that failed, a node that did not
// answer, a cursor that came back, or a read that did not end. what names
// the audit in that reason.
func k8sSealedAuditPages(ctx context.Context, sb *microvm.Sandbox, kind, what string, each func(sdktypes.AuditEvent)) string {
	cursor := ""
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page == k8sRejectMaxPages {
			return fmt.Sprintf("the read of %s did not end in %d pages", what, k8sRejectMaxPages)
		}
		actx, cancel := context.WithTimeout(ctx, k8sSealedAuditTimeout)
		p, err := sb.Audit(actx, sdktypes.AuditOptions{Kind: kind, Limit: k8sRejectPageSize, Cursor: cursor})
		cancel()
		if err != nil {
			return what + " could not be read: " + err.Error()
		}
		// A partial page's records go to each too (the worker's name is best
		// effort); the reason says the read is not whole.
		for _, e := range p.Events {
			each(e)
		}
		if p.Coverage.Partial {
			why := what + " is partial (nodes that did not answer: " + strings.Join(p.Coverage.Missing, ", ") + ")"
			if len(p.Coverage.Removed) > 0 {
				why += "; removed nodes " + strings.Join(p.Coverage.Removed, ", ")
			}
			return why
		}
		if p.NextCursor == "" {
			return ""
		}
		if seen[p.NextCursor] {
			return "the read of " + what + " went round (a page cursor came back again)"
		}
		seen[p.NextCursor] = true
		cursor = p.NextCursor
	}
}

// k8sSealedReadRejects reads every page of the probe sandbox's own egress
// audit. Anything that leaves the read short sets Why, and then no record
// counts.
func k8sSealedReadRejects(ctx context.Context, sb *microvm.Sandbox) k8sSealedRejects {
	out := k8sSealedRejects{Read: true, At: map[string][]time.Time{}}
	out.Why = k8sSealedAuditPages(ctx, sb, k8sRejectKind, "the probe sandbox's egress audit", func(e sdktypes.AuditEvent) {
		switch {
		case e.Dropped > 0:
			out.Lost = append(out.Lost, k8sAuditLoss{At: e.Time, Dropped: e.Dropped})
		case e.Kind == k8sRejectKind && e.Result == k8sRejectResult && e.Reason == k8sRejectReason:
			out.At[e.Destination] = append(out.At[e.Destination], e.Time)
		}
	})
	return out
}

// k8sRejectKey is a try's address and port as a record names them.
func k8sRejectKey(t netprobe.Target) string { return net.JoinHostPort(t.Addr, strconv.Itoa(t.Port)) }

// k8sSealedRecords is what the grade knows of the gateway's records: each
// address:port refused at once that has a record in the probe's window,
// whether the records were read at all, why none counts, if so, and
// whether the workers' settings hide egress attribution. Its zero value is
// records not read.
type k8sSealedRecords struct {
	refused            map[string]bool
	read               bool
	why                string
	attributionUnknown bool
}

// k8sNoAttestation is why no record counts when the probe sandbox's
// verified guest_attestation record was not read.
const k8sNoAttestation = "verify could not read the probe sandbox's newest verified guest_attestation record (there was none, or its audit could not be read whole), so the records' window has no start: a record of the address's last holder could fall in it"

// k8sSealedRecordsOf is the run's records for the grade: those in the
// probe's window. attribution is the spec's (k8sSealedAttribution).
//
// The window starts at the probe sandbox's own newest verified
// guest_attestation record, which the same worker wrote on the same clock
// as the gateway's records, once the guest had booted, plus one gateway
// read and a margin (k8sRejectWindowStart). The run is not asked for
// until that long after the create returned (k8sSealedRunAfter), so the
// probe's own tries come after the start. It ends at the read, with the
// clock skew a document gets (that bound is on this machine's clock). With
// no such record, or with records the log lost at or after it, no gateway
// record counts.
//
// The gateway files a refusal under the sandbox that held the source
// address when the refusal happened, and only when its time at the
// address surely holds it (egress Gateway.ReadFlows); a refusal it can't
// place, such as one from just before a handover or from before a gateway
// restart, goes to no one. One gap is left (TODOS.md): when an address is
// freed before sandboxd detaches its sandbox from the gateway (a Docker
// sandbox with no pause container, at a destroy, stop, die or OOM; a
// detach that failed and waits for its retry), the next holder's refusals
// can be filed under the sandbox that had it. That can't put another
// sandbox's record in the probe's window, so it can't make a wrong PASS.
// The probe sandbox is a Firecracker or Nitro guest: its driver keeps the
// address until the guest is destroyed and detaches it (held) before
// freeing it, so no one else has the address while the probe runs.
// Nothing from before the probe sandbox's attach is filed under it, so
// the last holder's refusals are not either; and the window starts only
// k8sRejectWindowStart (3 s) after the attestation record. A worker
// whose gateway predates this files a refusal under whoever holds the
// address when it reads: there the start keeps out the last holder's
// refusals for an address that changed hands before the guest booted, if
// the gateway reads on time, but not those a gateway restart while the
// probe ran files again.
func k8sSealedRecordsOf(run k8sSealedRun, attribution string) k8sSealedRecords {
	recs := k8sSealedRecords{read: run.Rejects.Read, why: run.Rejects.Why, attributionUnknown: attribution == ""}
	switch {
	case recs.why != "" || !recs.read:
		return recs
	case run.AttestedAt.IsZero():
		recs.why = k8sNoAttestation
		return recs
	}
	if n := run.Rejects.lostSince(run.AttestedAt); n > 0 {
		recs.why = fmt.Sprintf("the probe sandbox's egress audit lost %d records at or after its guest_attestation record", n)
		return recs
	}
	from := run.AttestedAt.Add(k8sRejectWindowStart)
	recs.refused = run.Rejects.recorded(from, run.Got.Add(k8sSealedRejectWait+nitroattest.MaxClockSkew))
	return recs
}

// unrecorded is what the grade says of refusals at once that no record
// counts for.
func (r k8sSealedRecords) unrecorded() string {
	switch {
	case r.why != "":
		return "; the egress gateway's records of its refusals do not count: " + r.why
	case !r.read:
		return ""
	}
	s := "; the probe sandbox's egress audit has no record of the egress gateway refusing them in the probe's window (the gateway records a source, address and port once in five minutes, and meters its records)"
	if r.attributionUnknown {
		s += "; the workers' settings do not show whether egress attribution (" + k8sEgressAttributionEnv + ") is on where the probe ran, and with it off the egress gateway's refusals leave no record"
	}
	return s
}
