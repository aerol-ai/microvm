package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/docker/netstats"
	"github.com/aerol-ai/microvm/pkg/models"
)

// EnsureNetstatsReady boots the per-sandbox network byte-counter poller
// under a single-flight latch. Same lazy-bootstrap shape as
// EnsureLayer4Ready: caller pays the bootstrap cost only once across the
// daemon's lifetime, and the poller goroutine survives until ctx — typically
// the daemon's signal context — is cancelled.
//
// Failure here is non-fatal: callers log and continue. Without the poller,
// network counters stay at zero and quotas never trigger; both Create and
// reads of /network/usage still work.
func (s *Service) EnsureNetstatsReady(ctx context.Context) error {
	if s.netstatsReady.Load() {
		return nil
	}
	s.netstatsMu.Lock()
	defer s.netstatsMu.Unlock()
	if s.netstatsReady.Load() {
		return nil
	}
	if s.cfg.NetstatsPollInterval <= 0 {
		return errors.New("netstats poll interval must be > 0")
	}
	if s.events == nil {
		return errors.New("netstats requires the docker events client for PID lookup")
	}

	poller := netstats.NewPoller(
		s.logger,
		netstats.NewReader(),
		s.events,
		netstatsServiceLister{svc: s},
		netstatsServiceSink{svc: s},
		s.cfg.NetstatsPollInterval,
	)
	if err := poller.Start(ctx); err != nil {
		return fmt.Errorf("start netstats poller: %w", err)
	}
	s.netstatsPoller = poller
	s.netstatsReady.Store(true)
	return nil
}

// GetNetworkUsage returns the current cumulative byte counters and
// configured limits for a sandbox. Callers handle ErrNotFound translation.
//
// Best-effort lazy bootstrap of the netstats poller: if boot's
// EnsureNetstatsReady failed (cold-start race against the docker daemon, etc.)
// this call retries it under the same single-flight latch. Failure is logged
// and swallowed — the caller still gets back whatever counters the store has,
// and the next call will retry again.
func (s *Service) GetNetworkUsage(ctx context.Context, id string) (*models.NetworkUsage, error) {
	if err := s.EnsureNetstatsReady(ctx); err != nil {
		s.logger.Warn("netstats lazy bootstrap failed; counters may be stale",
			"sandbox_id", id, "error", err)
	}
	sandbox, err := s.scopedGet(ctx, id)
	if err != nil {
		return nil, err
	}
	usage := &models.NetworkUsage{
		SandboxID:       sandbox.ID,
		BytesIn:         sandbox.NetworkBytesIn,
		BytesOut:        sandbox.NetworkBytesOut,
		BytesInLimit:    sandbox.NetworkBytesInLimit,
		BytesOutLimit:   sandbox.NetworkBytesOutLimit,
		QuotaExceeded:   sandbox.NetworkQuotaExceeded,
		QuotaExceededAt: sandbox.NetworkQuotaExceededAt,
	}
	if last := s.netstatsLastTick.Load(); last > 0 {
		t := time.Unix(0, last).UTC()
		usage.LastSampledAt = &t
	}
	return usage, nil
}

// SetNetworkLimits writes new caps (0 = unlimited) and re-evaluates the
// quota state. If the new limit moves the sandbox back under-quota, the
// matching ingress/egress block is cleared. If it leaves the sandbox over,
// the matching block is (re-)applied.
//
// Egress clears are conditional: NetworkBlockAll uses the same DOCKER-USER
// row as the quota egress block, so we must not lift it here when the
// operator's blanket egress block is still on. See pkg/docker/netrules
// commentary on the shared rule.
func (s *Service) SetNetworkLimits(ctx context.Context, id string, bytesInLimit, bytesOutLimit int64) (*models.NetworkUsage, error) {
	if bytesInLimit < 0 || bytesOutLimit < 0 {
		return nil, errors.New("network byte limits must be >= 0")
	}
	sandbox, err := s.scopedGet(ctx, id)
	if err != nil {
		return nil, err
	}
	if s.isFirecrackerSandbox(sandbox) && (bytesInLimit > 0 || bytesOutLimit > 0) {
		return nil, unsupportedFirecrackerOption("network byte limits")
	}
	if isPodSandbox(sandbox) {
		if err := podEgressUnsupported(&models.CreateSandboxRequest{NetworkBytesInLimit: bytesInLimit, NetworkBytesOutLimit: bytesOutLimit}); err != nil {
			return nil, err
		}
	}
	// A container crossing its cap is blocked by a firewall DROP: without the
	// firewall the cap would be stored and the over-quota flag set while the
	// traffic keeps flowing. Lifting a cap (0) is always allowed.
	if err := s.checkSandboxNetRules(sandbox, "set_network_limits", firewallPolicyFields(&models.CreateSandboxRequest{
		NetworkBytesInLimit: bytesInLimit, NetworkBytesOutLimit: bytesOutLimit,
	})); err != nil {
		return nil, err
	}
	// Stronger lazy-bootstrap case than GetNetworkUsage: setting a limit
	// implies the operator wants enforcement to start. If the poller is
	// down, "limit set, never enforced" is silent failure of a security
	// control. Best-effort still — the limit is persisted either way and
	// reconcile will re-evaluate; this just shortens the window before the
	// poller starts feeding the quota check.
	if err := s.EnsureNetstatsReady(ctx); err != nil {
		s.logger.Warn("netstats lazy bootstrap failed; quota enforcement may be delayed",
			"sandbox_id", id, "error", err)
	}
	if err := s.store.SetNetworkLimits(ctx, id, bytesInLimit, bytesOutLimit); err != nil {
		return nil, err
	}
	sandbox, err = s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}

	overIn := bytesInLimit > 0 && sandbox.NetworkBytesIn >= bytesInLimit
	overOut := bytesOutLimit > 0 && sandbox.NetworkBytesOut >= bytesOutLimit
	s.applyNetworkQuotaState(ctx, sandbox, overIn, overOut)

	return s.GetNetworkUsage(ctx, id)
}

// applyNetworkQuotaState reconciles iptables and the quota flag with the
// observed (over-in, over-out) state for a single sandbox. Idempotent on
// both sides — called from the poller sink, the SetNetworkLimits path, and
// the reconcile re-heal path.
func (s *Service) applyNetworkQuotaState(ctx context.Context, sandbox *models.Sandbox, overIn, overOut bool) {
	if sandbox == nil {
		return
	}
	if s.isWasmSandbox(sandbox) {
		s.syncWasmNetworkPolicy(ctx, sandbox, overIn, overOut)
		if overIn || overOut {
			if err := s.store.MarkNetworkQuotaExceeded(ctx, sandbox.ID, time.Now().UTC()); err != nil && !errors.Is(err, store.ErrNotFound) {
				s.logger.Warn("mark network quota exceeded failed",
					"sandbox_id", sandbox.ID, "error", err)
			}
		} else if sandbox.NetworkQuotaExceeded {
			if err := s.store.ClearNetworkQuotaExceeded(ctx, sandbox.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				s.logger.Warn("clear network quota exceeded failed",
					"sandbox_id", sandbox.ID, "error", err)
			}
		}
		return
	}

	// iptables reconciliation needs an IP to install rules against. A
	// sandbox in a state with no ContainerIP (stopped, between create and
	// runtime ready, etc.) has nothing to firewall — Start / reconcile
	// reapplies quota state via this same function once an IP exists.
	// Store-flag reconciliation below is intentionally NOT gated on the IP:
	// without that, a sandbox stopped while over-quota would have its
	// `quota_exceeded` flag stuck true even after the operator raises the
	// limit and the over-quota condition no longer holds.
	if sandbox.ContainerIP != "" {
		// Mirror the egress quota into the gateway's @blocked_src for a
		// gateway-mode sandbox (eng re-review D2). The DROP below stays as
		// the second layer.
		s.setEgressQuotaBlock(ctx, sandbox, overOut)
		cr, err := s.containerRuntimeForSandbox(sandbox)
		if err != nil {
			s.logger.Warn("apply network quota skipped: runtime has no container network rules",
				"sandbox_id", sandbox.ID, "error", err)
		} else {
			// Egress: only clear when NetworkBlockAll is also off. NetworkBlockAll
			// owns the same DOCKER-USER row, so ApplyNetworkBlockAll is the right
			// shared installer for the quota path too.
			if overOut {
				if err := cr.ApplyNetworkBlockAll(sandbox.ContainerIP); err != nil {
					s.logger.Warn("apply quota egress block failed",
						"sandbox_id", sandbox.ID, "ip", sandbox.ContainerIP, "error", err)
				}
			} else if !sandbox.NetworkBlockAll {
				if err := cr.ClearNetworkBlockEgress(sandbox.ContainerIP); err != nil {
					s.logger.Warn("clear quota egress block failed",
						"sandbox_id", sandbox.ID, "ip", sandbox.ContainerIP, "error", err)
				}
			}

			if overIn {
				if err := cr.ApplyNetworkBlockIngress(sandbox.ContainerIP); err != nil {
					s.logger.Warn("apply quota ingress block failed",
						"sandbox_id", sandbox.ID, "ip", sandbox.ContainerIP, "error", err)
				}
			} else {
				if err := cr.ClearNetworkBlockIngress(sandbox.ContainerIP); err != nil {
					s.logger.Warn("clear quota ingress block failed",
						"sandbox_id", sandbox.ID, "ip", sandbox.ContainerIP, "error", err)
				}
			}
		}
	}

	if overIn || overOut {
		if err := s.store.MarkNetworkQuotaExceeded(ctx, sandbox.ID, time.Now().UTC()); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.logger.Warn("mark network quota exceeded failed",
				"sandbox_id", sandbox.ID, "error", err)
		}
	} else if sandbox.NetworkQuotaExceeded {
		if err := s.store.ClearNetworkQuotaExceeded(ctx, sandbox.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.logger.Warn("clear network quota exceeded failed",
				"sandbox_id", sandbox.ID, "error", err)
		}
	}
}

// netstatsServiceLister adapts Service to the netstats.SandboxLister
// interface. Defined as a wrapper struct so Service itself doesn't grow a
// public NetstatsTargets method that would be confusing on the API surface.
type netstatsServiceLister struct{ svc *Service }

func (l netstatsServiceLister) NetstatsTargets(ctx context.Context) []netstats.Target {
	rows, err := l.svc.store.ListNetstatsTargets(ctx)
	if err != nil {
		l.svc.logger.Warn("netstats: list sandboxes failed", "error", err)
		return nil
	}
	out := make([]netstats.Target, 0, len(rows))
	for _, row := range rows {
		// Sandboxes with both limits at 0 (unlimited) and counters already
		// at 0 are still polled — operators expect /network/usage to reflect
		// real traffic even before they set a limit.
		ref := row.ContainerID
		if ref == "" {
			ref = row.ID
		}
		out = append(out, netstats.Target{
			SandboxID:    row.ID,
			ContainerRef: ref,
			Seen:         netstats.Seen{PID: row.Seen.PID, BytesIn: row.Seen.BytesIn, BytesOut: row.Seen.BytesOut},
		})
	}
	return out
}

// netstatsServiceSink adapts Service to the netstats.SampleSink interface.
type netstatsServiceSink struct{ svc *Service }

func (k netstatsServiceSink) HandleSamples(ctx context.Context, samples []netstats.Sample) {
	k.svc.drainWasmNetworkCounters(ctx)
	netstats.RecordActiveTCPFloor(k.activeTCPFloorCount(samples))
	k.handleNetworkSamples(ctx, samples)
}

// activeTCPFloorCount counts the sandboxes in one poll that the idle sweep
// treats as active only because a TCP connection is open: no bytes moved,
// and the sweep reads the netstats floor because a direct-route bypass is
// on (activityFloorFor). Without a bypass the floor is not read, so no
// sandbox is held awake this way and the count is 0. Only the poller's
// samples are counted here; the WASM mediator's never carry ActiveTCP.
func (k netstatsServiceSink) activeTCPFloorCount(samples []netstats.Sample) int {
	if !k.svc.anyBypassEnabled() {
		return 0
	}
	held := 0
	for _, sample := range samples {
		if sample.ActiveTCP && sample.BytesIn == 0 && sample.BytesOut == 0 {
			held++
		}
	}
	return held
}

func (k netstatsServiceSink) handleNetworkSamples(ctx context.Context, samples []netstats.Sample) {
	if len(samples) == 0 {
		return
	}
	deltas := make([]store.NetCounterDelta, 0, len(samples))
	applied := make([]netstats.Sample, 0, len(samples)) // applied[i] produced deltas[i]
	for _, sample := range samples {
		// Activity floor for the idle sweep under bypass-on: record the
		// SampledAt of any network activity before the zero-byte skip. Warm
		// bypass traffic no longer touches through sandboxd, and L4/TLS can
		// also be an idle-but-established TCP socket with no byte delta.
		if sample.BytesIn > 0 || sample.BytesOut > 0 || sample.ActiveTCP {
			k.svc.recordNetstatsActivity(sample.SandboxID, sample.SampledAt)
		}
		if sample.BytesIn == 0 && sample.BytesOut == 0 && sample.Seen == nil {
			continue
		}
		delta := store.NetCounterDelta{
			SandboxID: sample.SandboxID, BytesIn: sample.BytesIn, BytesOut: sample.BytesOut,
		}
		// The new reading goes in the same UPDATE as the bytes it produced
		// (issue #69): if the batch fails, neither is stored, and the next
		// poll measures from the old reading and credits these bytes then.
		if sample.Seen != nil {
			delta.Seen = &store.NetSeen{PID: sample.Seen.PID, BytesIn: sample.Seen.BytesIn, BytesOut: sample.Seen.BytesOut}
		}
		deltas = append(deltas, delta)
		applied = append(applied, sample)
	}

	// One write transaction per batch of sandboxes, and the post-update
	// totals come back from the UPDATE. A poll used to cost one commit and a
	// full four-query re-read per sandbox, all on the single writer, so a
	// poll over a dense node held up creates for a quarter of a second.
	// Totals cover only the batches that committed, so usage below is never
	// reported for bytes that were not stored.
	totals, err := k.svc.store.ApplyNetCounterDeltas(ctx, deltas)
	if err != nil {
		k.svc.logger.Warn("netstats: update counters failed",
			"samples", len(deltas), "applied", len(totals), "error", err)
	}
	for _, t := range totals {
		if k.svc.testAfterNetstatsUpdate != nil {
			k.svc.testAfterNetstatsUpdate()
		}
		sample := applied[t.Index]
		if sample.BytesIn == 0 && sample.BytesOut == 0 {
			// Only a new reading was stored (a restarted container that has
			// not sent anything yet): the totals did not move, so there is
			// no usage to report and no quota to re-check.
			continue
		}
		// Mirror the per-tick byte deltas as egress/ingress usage samples.
		// No-op without a reporter; the poller goroutine is already off the
		// request path.
		k.svc.emitNetworkUsage(ctx, t.SandboxID, t.OwnerRef, sample.BytesIn, sample.BytesOut, sample.SampledAt)

		overIn := t.BytesInLimit > 0 && t.BytesIn >= t.BytesInLimit
		overOut := t.BytesOutLimit > 0 && t.BytesOut >= t.BytesOutLimit
		if !overIn && !overOut && !t.QuotaExceeded {
			continue
		}
		// Enforcing or lifting a quota needs the whole row (IP, runtime,
		// egress mode). Only sandboxes at or over a cap, or still flagged,
		// get here, so the re-read is the rare path. Recompute from the
		// re-read so a SetNetworkLimits change since the UPDATE is honoured.
		sandbox, err := k.svc.store.Get(ctx, t.SandboxID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			k.svc.logger.Warn("netstats: re-fetch sandbox failed",
				"sandbox_id", t.SandboxID, "error", err)
			continue
		}
		overIn = sandbox.NetworkBytesInLimit > 0 && sandbox.NetworkBytesIn >= sandbox.NetworkBytesInLimit
		overOut = sandbox.NetworkBytesOutLimit > 0 && sandbox.NetworkBytesOut >= sandbox.NetworkBytesOutLimit
		if overIn || overOut || sandbox.NetworkQuotaExceeded {
			k.svc.applyNetworkQuotaState(ctx, sandbox, overIn, overOut)
		}
	}

	k.svc.netstatsLastTick.Store(samples[len(samples)-1].SampledAt.UnixNano())
}
