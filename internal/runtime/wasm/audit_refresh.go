package wasm

import (
	"context"
	"errors"
	"expvar"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// Each running WASM sandbox posts its egress records with a capability the
// node's ingest key signed, handed to its worker at create, start, restore
// and resident start. Before #2059 it lasted 365 days and was never
// replaced, so a sandbox running longer, or a change of the ingest key,
// left its records refused. Now a capability lasts 30 days, and a daily
// pass hands each running sandbox a new one when under 15 days are left,
// by set_audit_binding: the binding changes, the guest keeps running. The
// first pass runs at boot, right after adoption: an adopted worker's
// capability is of unknown age and maybe of the key before a rotation, so
// it must not wait a day for the next pass after a failed push. While a
// sandbox still lacks a capability it can keep, a pass runs again 5 to 10
// minutes on, and after the first pass such a sandbox counts as expiring
// (AuditCapabilityCounts), so the alert sees a push that keeps failing.
//
// A worker from before set_audit_binding cannot take a new capability. It
// keeps the one it has, and gets the old 365-day lifetime on any later
// instantiation, as before #2059: a 30-day one would run out under it.
// Only adopted workers can be that old: a worker this sandboxd starts runs
// this binary, or the root helper's, installed with it.

const (
	// AuditCapabilityTTL is a capability's lifetime on a worker that takes
	// a new one while it runs.
	AuditCapabilityTTL = 30 * 24 * time.Hour
	// AuditCapabilityLegacyTTL is the lifetime on a worker from before
	// set_audit_binding, or one not yet known not to be.
	AuditCapabilityLegacyTTL = 365 * 24 * time.Hour
	// auditCapabilityRenewBefore: a sandbox with less than this left gets a
	// new capability. Two weeks of daily passes before one runs out.
	auditCapabilityRenewBefore = 15 * 24 * time.Hour
	// auditCapabilityRefreshEvery is how often the pass runs.
	auditCapabilityRefreshEvery = 24 * time.Hour
	// auditCapabilityRetryEvery is the least wait before a pass runs again
	// for sandboxes whose push failed; a random part as long again spreads
	// nodes that booted together. The previous key's window is a day.
	auditCapabilityRetryEvery = 5 * time.Minute
	// auditCapabilityExpiringWithin is when a capability counts as
	// expiring (AuditCapabilityCounts, the SandboxdWasmAuditCapabilityExpiring
	// alert): after a week of failed passes.
	auditCapabilityExpiringWithin = 7 * 24 * time.Hour
	// auditCapabilityPushTimeout bounds one push to one worker.
	auditCapabilityPushTimeout = 5 * time.Second
	// auditCapabilityPushParallel is how many workers a pass pushes to at
	// once, so a few hung workers do not hold the rest back.
	auditCapabilityPushParallel = 8
)

var (
	auditCapabilityRefreshed     = expvar.NewInt("aerolvm_wasm_audit_capability_refreshed_total")
	auditCapabilityRefreshFailed = expvar.NewInt("aerolvm_wasm_audit_capability_refresh_failed_total")
)

// auditCapState is the last capability a sandbox was handed.
type auditCapState struct {
	socket string
	expiry time.Time
}

// auditSocketState is what is known of a worker's support for
// set_audit_binding. A socket with none is a worker this sandboxd started.
type auditSocketState uint8

const (
	// auditSocketAdopted: a worker from the sandboxd before, not yet asked.
	auditSocketAdopted auditSocketState = iota + 1
	// auditSocketLegacy: it answered that it does not know the message.
	auditSocketLegacy
	// auditSocketCapable: it took a new capability.
	auditSocketCapable
)

// auditBindingSetter is the worker client's set_audit_binding. Optional,
// so test fakes written before it keep compiling; a client without it is
// a worker that cannot take one.
type auditBindingSetter interface {
	SetAuditBinding(ctx context.Context, sandboxID, capability, incarnationID string) error
	SupportsAuditBinding(ctx context.Context) (bool, error)
}

// AuditRefreshReport is what one pass did.
type AuditRefreshReport struct {
	Refreshed int // sandboxes handed a new capability
	Failed    int // sandboxes still running whose new capability did not reach them
	Legacy    int // sandboxes on workers that cannot take one
	// Pending is the running sandboxes, on workers not known to be too
	// old, that still need a new capability after the pass: the run loop
	// runs another within minutes.
	Pending int
}

func (d *Driver) auditClock() time.Time {
	if d.auditNow != nil {
		return d.auditNow().UTC()
	}
	return time.Now().UTC()
}

// auditTTLFor is the lifetime of a capability for the worker on socket.
func (d *Driver) auditTTLFor(socket string) time.Duration {
	d.auditMu.Lock()
	state := d.auditSockets[socket]
	d.auditMu.Unlock()
	if state == auditSocketAdopted || state == auditSocketLegacy {
		return AuditCapabilityLegacyTTL
	}
	return AuditCapabilityTTL
}

// noteAuditCapability remembers when sandboxID's capability runs out.
func (d *Driver) noteAuditCapability(sandboxID, socket, capability string) {
	_, _, expiry, ok := auditlog.CapabilityFields(capability)
	d.auditMu.Lock()
	defer d.auditMu.Unlock()
	if d.auditCaps == nil {
		d.auditCaps = make(map[string]auditCapState)
	}
	if !ok {
		// Unknown: the next pass hands it a new one.
		delete(d.auditCaps, sandboxID)
		return
	}
	d.auditCaps[sandboxID] = auditCapState{socket: socket, expiry: expiry}
}

// noteAdoptedWorker marks a worker the sandboxd before left running: its
// support for set_audit_binding is not known until it is asked.
func (d *Driver) noteAdoptedWorker(socket string) {
	if socket == "" {
		return
	}
	d.auditMu.Lock()
	defer d.auditMu.Unlock()
	if d.auditSockets == nil {
		d.auditSockets = make(map[string]auditSocketState)
	}
	if d.auditSockets[socket] == 0 {
		d.auditSockets[socket] = auditSocketAdopted
	}
}

type auditTarget struct {
	sandboxID string
	socket    string
}

// RefreshAuditCapabilities hands each running sandbox that needs one a new
// capability: when its capability is of unknown age, has less than
// auditCapabilityRenewBefore left, or outlives AuditCapabilityTTL (handed
// while its worker was not yet known to take a new one), and when its
// worker is adopted or was too old before (asked again: it may have been
// replaced). A failed push leaves the worker the capability it has.
func (d *Driver) RefreshAuditCapabilities(ctx context.Context) AuditRefreshReport {
	return d.refreshAuditCapabilities(ctx, false)
}

// refreshAuditCapabilities is one pass. A retry pass leaves out workers
// known to be too old: asking one mints a capability it cannot take, and
// the daily pass asks them again.
func (d *Driver) refreshAuditCapabilities(ctx context.Context, retry bool) AuditRefreshReport {
	var report AuditRefreshReport
	if d == nil || d.auditCapabilityIssuer == nil {
		return report
	}
	d.auditRefreshMu.Lock()
	defer d.auditRefreshMu.Unlock()
	now := d.auditClock()
	targets, known, sockets := d.auditTargets()
	var due []auditTarget
	d.auditMu.Lock()
	for id := range d.auditCaps {
		if !known[id] {
			delete(d.auditCaps, id)
		}
	}
	for sock := range d.auditSockets {
		if !sockets[sock] {
			delete(d.auditSockets, sock)
		}
	}
	inUse := make(map[string]bool, len(targets))
	for _, t := range targets {
		inUse[t.socket] = true
		if retry && d.auditSockets[t.socket] == auditSocketLegacy {
			continue
		}
		if d.auditDueLocked(t, now) {
			due = append(due, t)
		}
	}
	// Adopted workers with no running sandbox (resident hosts) are asked
	// whether they take a new capability, so the next sandbox placed on
	// one gets the lifetime that fits it.
	var idle []string
	for sock, state := range d.auditSockets {
		if state == auditSocketAdopted && !inUse[sock] {
			idle = append(idle, sock)
		}
	}
	d.auditMu.Unlock()
	for _, sock := range idle {
		if ctx.Err() != nil {
			break
		}
		d.probeAuditSocket(ctx, sock)
	}

	var refreshed, failed, legacy atomic.Int64
	sem := make(chan struct{}, auditCapabilityPushParallel)
	var wg sync.WaitGroup
	for _, t := range due {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(t auditTarget) {
			defer func() { <-sem; wg.Done() }()
			switch d.pushAuditCapability(ctx, t) {
			case auditPushDone:
				refreshed.Add(1)
			case auditPushFailed:
				failed.Add(1)
			case auditPushLegacy:
				legacy.Add(1)
			}
		}(t)
	}
	wg.Wait()
	report.Refreshed, report.Failed, report.Legacy = int(refreshed.Load()), int(failed.Load()), int(legacy.Load())
	auditCapabilityRefreshed.Add(int64(report.Refreshed))
	auditCapabilityRefreshFailed.Add(int64(report.Failed))
	if ctx.Err() == nil {
		report.Pending = d.auditPending(now)
		d.auditFirstPass.Store(true)
	}
	return report
}

// auditDueLocked is whether t needs a new capability: it has none this
// sandboxd handed it, its worker is adopted or was too old, it has less
// than auditCapabilityRenewBefore left, or it outlives AuditCapabilityTTL
// (handed while its worker was not yet known to take a new one). Called
// with auditMu held.
func (d *Driver) auditDueLocked(t auditTarget, now time.Time) bool {
	st, ok := d.auditCaps[t.sandboxID]
	left := st.expiry.Sub(now)
	state := d.auditSockets[t.socket]
	return !ok || st.socket != t.socket ||
		state == auditSocketAdopted || state == auditSocketLegacy ||
		left < auditCapabilityRenewBefore ||
		left > AuditCapabilityTTL+time.Hour
}

// auditPending is how many running sandboxes, on workers not known to be
// too old, still need a new capability.
func (d *Driver) auditPending(now time.Time) int {
	targets, _, _ := d.auditTargets()
	d.auditMu.Lock()
	defer d.auditMu.Unlock()
	pending := 0
	for _, t := range targets {
		if d.auditSockets[t.socket] != auditSocketLegacy && d.auditDueLocked(t, now) {
			pending++
		}
	}
	return pending
}

// auditTargets returns the running sandboxes and their workers, every
// sandbox the driver holds, and every worker socket still in use.
func (d *Driver) auditTargets() (targets []auditTarget, known, sockets map[string]bool) {
	known, sockets = make(map[string]bool), make(map[string]bool)
	d.mu.Lock()
	for id, inst := range d.byID {
		known[id] = true
		if inst == nil || inst.socketPath == "" {
			continue
		}
		sockets[inst.socketPath] = true
		if inst.status == models.SandboxStatusStarted {
			targets = append(targets, auditTarget{sandboxID: id, socket: inst.socketPath})
		}
	}
	d.mu.Unlock()
	d.residentMu.Lock()
	buckets := make([]*residentBucket, 0, len(d.residentBuckets))
	for _, b := range d.residentBuckets {
		buckets = append(buckets, b)
	}
	d.residentMu.Unlock()
	for _, b := range buckets {
		b.mu.Lock()
		for _, h := range b.hosts {
			sockets[h.socket] = true
		}
		b.mu.Unlock()
	}
	return targets, known, sockets
}

type auditPushResult uint8

const (
	auditPushDone auditPushResult = iota + 1
	auditPushFailed
	auditPushLegacy
	auditPushGone
)

// pushAuditCapability mints t's new capability and hands it to its worker.
// The capability is AuditCapabilityTTL long: a worker that cannot take it
// never gets it.
func (d *Driver) pushAuditCapability(ctx context.Context, t auditTarget) auditPushResult {
	setter, ok := d.newWorkerClient(t.socket).(auditBindingSetter)
	if !ok {
		return d.markAuditLegacy(t)
	}
	capability, incarnationID, err := d.auditCapabilityIssuer(t.sandboxID, AuditCapabilityTTL)
	if err == nil {
		pushCtx, cancel := context.WithTimeout(ctx, auditCapabilityPushTimeout)
		err = setter.SetAuditBinding(pushCtx, t.sandboxID, capability, incarnationID)
		cancel()
	}
	switch {
	case err == nil:
		d.noteAuditCapability(t.sandboxID, t.socket, capability)
		d.auditMu.Lock()
		if d.auditSockets == nil {
			d.auditSockets = make(map[string]auditSocketState)
		}
		d.auditSockets[t.socket] = auditSocketCapable
		d.auditMu.Unlock()
		return auditPushDone
	case errors.Is(err, worker.ErrAuditBindingUnsupported):
		return d.markAuditLegacy(t)
	case errors.Is(err, worker.ErrAuditBindingStale):
		// A restore or recreate bound a new incarnation while the push was
		// out, with a capability of its own: nothing to refresh.
		return auditPushGone
	case !d.stillRunningOn(t):
		// Stopped or moved while the push was out: nothing to refresh.
		return auditPushGone
	}
	if d.logger != nil {
		d.logger.Warn("wasm: new egress audit capability not handed to a running sandbox; it keeps the one it has",
			"sandbox_id", t.sandboxID, "socket", t.socket, "error", err)
	}
	return auditPushFailed
}

// markAuditLegacy records a worker that cannot take a new capability, and
// logs it the first time.
func (d *Driver) markAuditLegacy(t auditTarget) auditPushResult {
	d.auditMu.Lock()
	if d.auditSockets == nil {
		d.auditSockets = make(map[string]auditSocketState)
	}
	first := d.auditSockets[t.socket] != auditSocketLegacy
	d.auditSockets[t.socket] = auditSocketLegacy
	d.auditMu.Unlock()
	if first && d.logger != nil {
		d.logger.Info("wasm: a worker from before this sandboxd cannot take a new egress audit capability; it keeps its own, which lasts 365 days from when it was handed. Recreate the sandbox to move it to a current worker",
			"sandbox_id", t.sandboxID, "socket", t.socket)
	}
	return auditPushLegacy
}

// probeAuditSocket asks an adopted worker whether it takes a new
// capability. No answer leaves it adopted, to be asked on the next pass.
func (d *Driver) probeAuditSocket(ctx context.Context, socket string) {
	state := auditSocketLegacy
	if setter, ok := d.newWorkerClient(socket).(auditBindingSetter); ok {
		probeCtx, cancel := context.WithTimeout(ctx, auditCapabilityPushTimeout)
		takes, err := setter.SupportsAuditBinding(probeCtx)
		cancel()
		if err != nil {
			return
		}
		if takes {
			state = auditSocketCapable
		}
	}
	d.auditMu.Lock()
	if d.auditSockets[socket] == auditSocketAdopted {
		d.auditSockets[socket] = state
	}
	d.auditMu.Unlock()
}

func (d *Driver) stillRunningOn(t auditTarget) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	inst := d.byID[t.sandboxID]
	return inst != nil && inst.status == models.SandboxStatusStarted && inst.socketPath == t.socket
}

// AuditCapabilityCounts is how many running sandboxes have a capability
// that runs out within auditCapabilityExpiringWithin (or has run out), and
// how many are on workers that cannot take a new one. After the first
// pass, a running sandbox on a worker not known to be too old that holds
// no capability this sandboxd handed it counts as expiring too: an adopted
// sandbox whose push keeps failing, whose capability may be of a key no
// longer accepted. It walks every running sandbox under auditMu, once per
// metrics scrape.
func (d *Driver) AuditCapabilityCounts() (expiring, legacy int) {
	if d == nil {
		return 0, 0
	}
	now := d.auditClock()
	firstPassDone := d.auditFirstPass.Load()
	targets, _, _ := d.auditTargets()
	d.auditMu.Lock()
	defer d.auditMu.Unlock()
	for _, t := range targets {
		state := d.auditSockets[t.socket]
		if state == auditSocketLegacy {
			legacy++
		}
		st, ok := d.auditCaps[t.sandboxID]
		switch {
		case ok && st.socket == t.socket:
			if st.expiry.Sub(now) < auditCapabilityExpiringWithin {
				expiring++
			}
		case firstPassDone && state != auditSocketLegacy:
			expiring++
		}
	}
	return expiring, legacy
}

// auditRetryWait is the wait before a retry pass: auditCapabilityRetryEvery
// (or the test's auditRetryEvery), plus a random part up to as long again,
// so nodes that booted together do not retry together.
func (d *Driver) auditRetryWait() time.Duration {
	base := d.auditRetryEvery
	if base <= 0 {
		base = auditCapabilityRetryEvery
	}
	return base + rand.N(base)
}

// RunAuditCapabilityRefresh runs a pass now, then every day, until ctx
// ends; while a pass leaves sandboxes pending, a retry pass runs 5 to 10
// minutes on. Call it once, after adoption.
func (d *Driver) RunAuditCapabilityRefresh(ctx context.Context) {
	if d == nil || d.auditCapabilityIssuer == nil {
		return
	}
	every := d.auditRefreshEvery
	if every <= 0 {
		every = auditCapabilityRefreshEvery
	}
	full := true
	var nextFull time.Time
	for {
		report := d.refreshAuditCapabilities(ctx, !full)
		if full {
			nextFull = time.Now().Add(every)
		}
		if d.logger != nil && (report.Refreshed != 0 || report.Failed != 0 || report.Legacy != 0) {
			d.logger.Info("wasm: egress audit capabilities refreshed", "refreshed", report.Refreshed,
				"failed", report.Failed, "legacy_workers", report.Legacy, "pending", report.Pending, "retry_pass", !full)
		}
		wait := time.Until(nextFull)
		full = true
		if report.Pending > 0 {
			if retryWait := d.auditRetryWait(); retryWait < wait {
				wait, full = retryWait, false
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
