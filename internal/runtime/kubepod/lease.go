package kubepod

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
)

// The lease fence, worker side (plans/security-gaps-m1-m4.md §6.4, eng
// review D17).
//
// In cluster mode the leader recreates a failover.policy=recreate sandbox
// on another worker once it has seen the sandbox's worker dead for its
// grace. A pod does not stop with its worker: a dead or cut-off worker
// deletes nothing, and a pod on a node nobody can reach keeps running. So
// the pod holds a lease, enforced by its own toolboxd (cmd/toolboxd
// pod_lease.go), which ends the sandbox when it runs out. This worker
// renews it over the pinned mTLS link, but never past the end of its own
// ownership lease (Config.LeaseEnd): the lease the leader saw. The leader
// lets that lease run out, then waits as long again, before it recreates
// the sandbox anywhere (internal/service ownership_lease.go), so the old
// copy has ended before a new one can start.
//
// The renewal names its end on the pod's clock, not this worker's: the
// worker maps its own lease end through the pod's last reading of its
// clock (leaseAnchor). A renewal that arrives late, or twice, so never
// runs past the end meant; one for another toolboxd process is not
// applied (podtrust.LeaseGrant).
//
// The other half is the worker that takes the sandbox over: it makes the
// new pod only once the old one is gone (retire). It asks Kubernetes to
// stop the old pod, which Kubernetes confirms once that pod's kubelet has
// stopped it. A pod on a node nobody can reach is never confirmed; it is
// removed by force only once its own lease has surely run out.

var (
	// ErrNoLease is a fenced pod's renewal with nothing to grant: this
	// worker cannot prove it still owns the sandbox (internal/service
	// PodLeaseEnd).
	ErrNoLease = errors.New("kubepod: this worker has no lease to give the sandbox's pod")
	// ErrPodLeaseEnded is a pod whose lease ran out: it is ending.
	ErrPodLeaseEnded = errors.New("kubepod: the sandbox pod's lease has run out; it is ending")
)

// leaseRenewFailures counts failed renewals. A pod whose renewals keep
// failing ends itself when its lease runs out, so a rising count needs a
// look (an unreachable pod, a worker that lost its own lease).
var leaseRenewFailures = expvar.NewInt("aerolvm_kubepod_lease_renew_failures_total")

// leaseSkewShare is the part of each grant held back for the two clocks
// running at slightly different rates: 1/64, about 230 ms of a 15 s lease,
// against drift measured in parts per million.
const leaseSkewShare = 64

// maxLeaseAnswer bounds a lease answer: three small fields.
const maxLeaseAnswer = 4 << 10

// leaseAnchor maps this worker's clock onto one toolboxd's: podNow is the
// pod's clock in a reading it sent, at is when this worker had that reading
// in hand. The pod read its clock before at, so at at its clock showed
// podNow or later, and an end E on this worker's clock is podNow+(E-at) or
// later on the pod's. Granting podNow+(E-at) never runs past E.
type leaseAnchor struct {
	boot   string
	podNow time.Duration
	at     time.Time
}

func (l *podLink) leaseAnchor() *leaseAnchor {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.anchor
}

func (l *podLink) setLeaseAnchor(a *leaseAnchor) {
	l.mu.Lock()
	l.anchor = a
	l.mu.Unlock()
}

// renew grants sandboxID's pod, over its pinned link l, a lease up to the
// end of this worker's own: one call, or two for a link with no reading of
// the pod's clock yet. It fails with ErrNoLease when there is nothing to
// grant, and when the pod holds no live lease after the call.
func (d *Driver) renew(ctx context.Context, l *podLink, sandboxID string) error {
	end, ok := d.cfg.LeaseEnd(sandboxID)
	if !ok {
		return fmt.Errorf("%w: sandbox %s", ErrNoLease, sandboxID)
	}
	a := l.leaseAnchor()
	if a == nil {
		st, at, err := d.leaseCall(ctx, l, podtrust.LeaseGrant{})
		if err != nil {
			return err
		}
		a = &leaseAnchor{boot: st.Boot, podNow: time.Duration(st.NowMs) * time.Millisecond, at: at}
	}
	left := end.Sub(a.at)
	left -= left / leaseSkewShare
	if left <= 0 {
		return fmt.Errorf("%w: sandbox %s: this worker's own lease has run out", ErrNoLease, sandboxID)
	}
	until := (a.podNow + left).Milliseconds()
	st, at, err := d.leaseCall(ctx, l, podtrust.LeaseGrant{Boot: a.boot, UntilMs: until})
	if err != nil {
		l.setLeaseAnchor(nil)
		return err
	}
	if st.Boot != a.boot {
		// Not this pod's toolboxd any more (with restartPolicy Never and a
		// pinned key, never seen): nothing was granted; read again.
		l.setLeaseAnchor(nil)
		return fmt.Errorf("kubepod: sandbox %s: the pod's toolboxd changed between two lease calls; nothing was granted", sandboxID)
	}
	l.setLeaseAnchor(&leaseAnchor{boot: st.Boot, podNow: time.Duration(st.NowMs) * time.Millisecond, at: at})
	if st.UntilMs <= st.NowMs {
		return fmt.Errorf("%w: sandbox %s: the grant came too late to be taken", ErrNoLease, sandboxID)
	}
	return nil
}

// requireGrant refuses to make fenced pod p for sandboxID when this worker
// has nothing to grant it now (ErrNoLease): the pod would take no adopt
// (toolboxd refuses one without a live lease) and be undone. An unfenced
// pod needs nothing.
func (d *Driver) requireGrant(p *Pod, sandboxID string) error {
	if leaseOf(p) <= 0 {
		return nil
	}
	if end, ok := d.cfg.LeaseEnd(sandboxID); !ok || !time.Now().Before(end) {
		return fmt.Errorf("%w: sandbox %s: no pod is made before this worker has proved it owns the sandbox", ErrNoLease, sandboxID)
	}
	return nil
}

// leaseCall sends g to the pod over l and returns its answer, with the time
// this worker had it in hand (the anchor's at).
func (d *Driver) leaseCall(ctx context.Context, l *podLink, g podtrust.LeaseGrant) (podtrust.LeaseState, time.Time, error) {
	var st podtrust.LeaseState
	body, err := json.Marshal(g)
	if err != nil {
		return st, time.Time{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, linkCallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.base+podtrust.LeasePath, bytes.NewReader(body))
	if err != nil {
		return st, time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.client.Do(req)
	if err != nil {
		return st, time.Time{}, fmt.Errorf("kubepod: renew the pod's lease: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxLeaseAnswer))
	at := time.Now()
	switch {
	case err != nil:
		return st, time.Time{}, fmt.Errorf("kubepod: renew the pod's lease: %w", err)
	case resp.StatusCode == http.StatusGone:
		return st, time.Time{}, ErrPodLeaseEnded
	case resp.StatusCode != http.StatusOK:
		return st, time.Time{}, fmt.Errorf("kubepod: renew the pod's lease: the pod answered %d %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	if err := json.Unmarshal(raw, &st); err != nil || st.Boot == "" {
		return podtrust.LeaseState{}, time.Time{}, errors.New("kubepod: renew the pod's lease: the answer is not a lease state")
	}
	return st, at, nil
}

// renewal is one fenced pod's renewal state: busy while a renewal runs,
// again when a pass came while it ran (it may carry a newer read, so the
// renewal runs once more as soon as it ends), failing while renewals fail
// (logged once a run).
type renewal struct {
	busy, again, failing bool
}

// renewEvery is the backstop between renewals: a third of the lease.
// Renewals follow the reads (RenewNow), which a pod-mode worker sends every
// fifth of a lease (internal/service ownership_lease_pod.go); this only
// runs when no read has come for that long, to retry a pod whose last
// renewal failed.
func (d *Driver) renewEvery() time.Duration {
	return max(d.cfg.Lease/3, 10*time.Millisecond)
}

// RenewNow asks RunLease for a renewal pass at once; it never blocks, and
// passes asked for while one runs fold into one. The service calls it after
// each authoritative read that proved the worker's lease
// (Service.OnOwnershipRead), so a pod's lease end moves with the worker's
// own when the read lands. On a timer of its own the pod could trail the
// read by up to a third of a lease, for the life of the process, and one
// failed read then ended it while the worker still owned it.
func (d *Driver) RenewNow() {
	select {
	case d.renewNow <- struct{}{}:
	default:
	}
}

// RunLease renews every fenced pod of this worker's after each read
// (RenewNow), and every renewEvery when no read comes, until ctx ends.
// Each pod is renewed on its own, bounded by renewEvery, so a pod that does
// not answer holds up no other. A no-op with the fence off (single-node
// mode).
func (d *Driver) RunLease(ctx context.Context) {
	if d.cfg.Lease <= 0 {
		return
	}
	every := d.renewEvery()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		d.renewAll(ctx, every)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.renewNow:
			t.Reset(every)
		}
	}
}

// renewAll starts a renewal, bounded by timeout, of every fenced pod of
// this worker's not already being renewed. It returns at once; wait waits
// for the renewals it started.
func (d *Driver) renewAll(ctx context.Context, timeout time.Duration) (wait func()) {
	pods, err := d.leasedPods(ctx)
	d.renewMu.Lock()
	wasListFailing := d.listFailing
	d.listFailing = err != nil
	d.pruneTakeoversLocked(time.Now())
	d.renewMu.Unlock()
	switch {
	case err != nil:
		leaseRenewFailures.Add(1)
		if !wasListFailing {
			d.logger.Warn("kubepod: cannot list this worker's pods; renewing the fenced pods of the last list over their pinned links",
				"pods", len(pods), "error", err)
		}
	case wasListFailing:
		d.logger.Info("kubepod: this worker's pods can be listed again")
	}
	var wg sync.WaitGroup
	seen := make(map[string]bool, len(pods))
	d.renewMu.Lock()
	for _, p := range pods {
		name := p.Metadata.Name
		seen[name] = true
		r := d.renewals[name]
		if r == nil {
			r = &renewal{}
			d.renewals[name] = r
		}
		if r.busy {
			// It may have read the worker's lease end before the read
			// that asked for this pass: run it again when it ends.
			r.again = true
			continue
		}
		r.busy = true
		wg.Add(1)
		go func(p *Pod, r *renewal) {
			defer wg.Done()
			d.renewOne(ctx, p, r, timeout)
		}(p, r)
	}
	for name, r := range d.renewals {
		if !seen[name] && !r.busy {
			delete(d.renewals, name)
		}
	}
	d.renewMu.Unlock()
	return wg.Wait
}

// renewOne renews p, proving it first if this worker holds no link to it
// (after a restart, say), and again while passes came during the renewal.
func (d *Driver) renewOne(ctx context.Context, p *Pod, r *renewal, timeout time.Duration) {
	id := sandboxIDOf(p)
	var err error
	for {
		err = d.renewPod(ctx, p, id, timeout)
		d.renewMu.Lock()
		if r.again && ctx.Err() == nil {
			r.again = false
			d.renewMu.Unlock()
			continue
		}
		r.busy, r.again = false, false
		break
	}
	wasFailing := r.failing
	r.failing = err != nil
	d.renewMu.Unlock()
	switch {
	case err != nil:
		leaseRenewFailures.Add(1)
		if !wasFailing {
			d.logger.Warn("kubepod: could not renew a sandbox pod's lease; the pod ends itself if this goes on",
				"sandbox_id", id, "pod", p.Metadata.Name, "error", err)
		}
	case wasFailing:
		d.logger.Info("kubepod: a sandbox pod's lease is renewed again", "sandbox_id", id, "pod", p.Metadata.Name)
	}
}

// renewPod is one renewal of p, bounded by timeout.
func (d *Driver) renewPod(ctx context.Context, p *Pod, id string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	l, err := d.link(ctx, p.Metadata.Name, p.Metadata.UID, p.Status.PodIP)
	if err != nil {
		return err
	}
	return d.renew(ctx, l, id)
}

// leasedPods is this worker's fenced pods that run with an address: from
// the watch's view while it is live, else one list. When the list fails
// (the API server is down or unreachable) it is the last list's pods, with
// the error: the pods are renewed over their pinned links, which need no
// API server, and what bounds each grant is the worker's own lease end,
// never the list. Ending every fenced pod because the API server was down
// for a lease would end pods their worker still owns.
func (d *Driver) leasedPods(ctx context.Context) ([]*Pod, error) {
	pods, live := d.cache.all()
	if !live {
		listed, _, err := d.client.ListPods(ctx, d.cfg.Namespace, d.selector())
		if err != nil {
			d.renewMu.Lock()
			last := d.lastLeased
			d.renewMu.Unlock()
			return last, err
		}
		pods = make([]*Pod, len(listed))
		for i := range listed {
			pods[i] = &listed[i]
		}
	}
	out := pods[:0:0]
	for _, p := range pods {
		if d.owns(p) && leaseOf(p) > 0 && p.Metadata.DeletionTimestamp == nil &&
			p.Status != nil && p.Status.Phase == PhaseRunning && p.Status.PodIP != "" {
			out = append(out, p)
		}
	}
	d.renewMu.Lock()
	d.lastLeased = out
	d.renewMu.Unlock()
	return out, nil
}

// takeover is an earlier pod of a sandbox this worker is taking over, by
// UID, when this worker first met it (seen), and when it last tried
// (touched).
type takeover struct {
	uid           string
	seen, touched time.Time
}

// takeoverForget is how long a takeover nobody tries again is kept: the
// recreate moved elsewhere or was dropped. Far past the longest wait
// (twice a lease), so no live wait is forgotten; one that is starts over,
// longer, never shorter.
const takeoverForget = 10 * time.Minute

// pruneTakeoversLocked forgets the takeovers not tried for takeoverForget.
// Callers hold renewMu.
func (d *Driver) pruneTakeoversLocked(now time.Time) {
	for name, t := range d.takeovers {
		if now.Sub(t.touched) > takeoverForget {
			delete(d.takeovers, name)
		}
	}
}

func (d *Driver) forgetTakeover(name string) {
	d.renewMu.Lock()
	delete(d.takeovers, name)
	d.renewMu.Unlock()
}

// retire ends an earlier pod of a sandbox this worker is taking over (a
// failover's recreate), or an earlier fenced pod of its own stuck stopping
// (nameTaken), and always answers ErrOldPodPresent: the new pod is made on
// a later try, once the old one is gone. The service lets a
// failover.policy=recreate create reach the driver only after an
// authoritative read gave the sandbox to this worker
// (requireOwnershipToStart), so the old pod is no longer anyone's.
//
//   - Running: Kubernetes is asked to stop it (by UID, with the stop's
//     grace), and confirms it gone once its kubelet has stopped it.
//   - Stopping, with a lease: removed by force once twice its longest
//     renewal has passed since this worker first met it. Its old worker
//     stopped renewing before the leader handed the sandbox on, so its
//     lease ran out, and its toolboxd ended it, before that.
//   - Stopping, with no lease (made with the fence off): only Kubernetes
//     confirming it gone ends the wait.
//
// The first meeting is kept in memory only: a restart meets the pod again
// and waits again, longer, never shorter.
func (d *Driver) retire(ctx context.Context, old *Pod) error {
	name, uid := old.Metadata.Name, old.Metadata.UID
	worker := old.Metadata.Labels[LabelWorker]
	now := time.Now()
	d.renewMu.Lock()
	d.pruneTakeoversLocked(now)
	t, ok := d.takeovers[name]
	if !ok || t.uid != uid {
		t = takeover{uid: uid, seen: now}
	}
	t.touched = now
	d.takeovers[name] = t
	d.renewMu.Unlock()
	if old.Metadata.DeletionTimestamp == nil {
		err := d.client.DeletePod(ctx, d.cfg.Namespace, name, uid, d.cfg.StopGrace)
		if err != nil && !isNotFound(err) && !isConflict(err) {
			return fmt.Errorf("kubepod: stop the earlier pod %s of worker %q: %w", name, worker, err)
		}
		d.logger.Info("kubepod: taking a sandbox over; asked Kubernetes to stop its earlier pod", "pod", name, "worker", worker)
		return fmt.Errorf("%w: pod %s of worker %q is asked to stop", ErrOldPodPresent, name, worker)
	}
	lease := leaseOf(old)
	if lease <= 0 {
		return fmt.Errorf("%w: pod %s of worker %q is stopping; it has no lease, so the new pod waits for its node to confirm it stopped", ErrOldPodPresent, name, worker)
	}
	wait := 2 * lease
	if since := now.Sub(t.seen); since < wait {
		return fmt.Errorf("%w: pod %s of worker %q is stopping; its node has not confirmed it, and it is removed by force once its lease has surely run out (in %s)",
			ErrOldPodPresent, name, worker, (wait - since).Round(time.Millisecond))
	}
	if err := d.client.ForceDeletePod(ctx, d.cfg.Namespace, name, uid); err != nil && !isNotFound(err) && !isConflict(err) {
		return fmt.Errorf("kubepod: remove the earlier pod %s of worker %q: %w", name, worker, err)
	}
	d.forgetTakeover(name)
	d.logger.Warn("kubepod: removed an earlier pod by force: its node never confirmed it stopped, and its lease ran out long ago",
		"pod", name, "worker", worker, "lease", lease)
	return fmt.Errorf("%w: pod %s of worker %q was removed by force", ErrOldPodPresent, name, worker)
}
