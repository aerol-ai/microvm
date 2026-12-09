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
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/internal/pool/kubepodpool"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Pod mode's warm pool (plans/security-gaps-m1-m4.md §6.2, "Warm pool",
// M4 PR 9). The refill (kubepodpool, on dockerpool's ticker) makes pods
// ahead of demand: each is the pod a create of its image, runtime and size
// would get, but with no sandbox ID, so its toolboxd waits to be adopted.
// Once it runs, its address is held shut at the egress gateway and the
// worker proves the pod (podlink.go). A create that matches takes one, and
// the claim makes no Kubernetes write:
//
//  1. the claim record, the kept spec that names the sandbox, is written
//     before anything of the sandbox reaches the pod;
//  2. the address is attached at the gateway with the CLAIMING sandbox's
//     policy, which takes it over from the pod's shut entry in one step
//     (sbruntime.AddressGate, the same gate a cold create waits on);
//  3. the adopt pushes the toolbox token and env over the pod's pinned
//     link, to the key the pod proved was its own, and starts the command.
//
// So no tenant code runs before the pod is bound to the sandbox (here and
// in toolboxd, which binds the first adopt's sandbox ID), and before the
// gateway holds its address for that sandbox. The pool serves no create
// that needs the lease fence (a failover.policy=recreate sandbox in
// cluster mode): its second fence is the pod's name, made from the sandbox
// ID (podName), which a parked pod cannot take without a write.
//
// A parked pod's address is never unknown to the gateway while it waits:
// attached shut at park time, in every full Sync (ParkedAddresses), and
// let go only when the pod is torn down or a claim takes it over.

// parkNamePrefix starts every pool pod's name. rootpolicy.ValidateID
// refuses sandbox IDs that start with "aerolvm-", and podName and
// legacyPodName give any other ID a name that starts with the ID or with
// "sb-h-", so no sandbox's pod ever has a pool pod's name.
const parkNamePrefix = "aerolvm-park-"

func isParkName(name string) bool { return strings.HasPrefix(name, parkNamePrefix) }

// parkName is the pod name of pool slot slotID ("park-" and 16 hex): the
// prefix, the slot's hex and podNameSuffix, so the part before the last
// "-" is the slot's own. A parked pod of an earlier release has no suffix
// ("aerolvm-park-" and hex); the prefix still finds it (isParkName), and
// the sweep removes it once no process holds it.
func parkName(slotID string) string {
	return parkNamePrefix + strings.TrimPrefix(slotID, "park-") + podNameSuffix
}

// WarmPool is the queue the driver claims parked pods from
// (kubepodpool.Pool).
type WarmPool interface {
	HasReady(key kubepodpool.Key) bool
	Acquire(ctx context.Context, key kubepodpool.Key, imageID string) (*kubepodpool.ParkedSlot, error)
	NoteMiss(key kubepodpool.Key)
	ReleasePark(slotID string)
	RetainFailedDestroy(slot *kubepodpool.ParkedSlot, err error)
}

// ParkGateway holds each parked pod's address at the egress gateway, shut,
// under the pod's name (internal/service AttachParked). Nil when sandbox
// pods have no gateway: then nothing is held anywhere.
type ParkGateway interface {
	AttachParked(ctx context.Context, name, ip string) error
	DetachParked(ctx context.Context, name, ip string)
}

// parkedPod is a pool pod this process made and has not handed to a
// create: being parked (no address yet) or parked.
type parkedPod struct {
	uid, ip string
	// spec is the pod as rendered: a claim compares the create's own pod
	// with it, never with the API server's copy (which has defaults and
	// canonical quantities of its own).
	spec  *Pod
	ready bool
}

// SetWarmPool wires the warm pool and the gateway that holds parked pods'
// addresses. Call it before the refill starts; nil pool turns it off.
func (d *Driver) SetWarmPool(pool WarmPool, gw ParkGateway) {
	d.warmMu.Lock()
	defer d.warmMu.Unlock()
	d.warm, d.parkGW = pool, gw
}

func (d *Driver) warmPool() WarmPool {
	d.warmMu.Lock()
	defer d.warmMu.Unlock()
	return d.warm
}

// DefaultRuntime is the runtime a create that names none gets: the pool's
// pinned images are parked for it.
func (d *Driver) DefaultRuntime() string { return d.cfg.DefaultRuntime }

// loadClaims reads which pool pods are sandboxes from their kept specs: a
// claimed pool pod's kept spec names its sandbox, and nothing else does.
func (d *Driver) loadClaims() error {
	names, err := d.specs.names(parkNamePrefix)
	if err != nil {
		return err
	}
	for _, name := range names {
		kept, err := d.specs.get(name)
		id := ""
		if err == nil {
			id = kept.Metadata.Annotations[AnnotationSandboxID]
		}
		if id == "" {
			// Unreadable: the sandbox stays unknown (Inspect answers an
			// error), and the sweep leaves the pod alone: it is claimed.
			d.logger.Warn("kubepod: a claimed warm pod's kept spec cannot be read", "pod", name, "error", err)
			d.claims[name] = ""
			continue
		}
		d.claims[name] = id
		d.claimed[id] = name
	}
	return nil
}

// claimOf is the sandbox a pool pod serves; claimed is false while it is
// parked. A claim whose kept spec cannot be read is claimed with no ID.
func (d *Driver) claimOf(name string) (id string, claimed bool) {
	d.warmMu.Lock()
	defer d.warmMu.Unlock()
	id, claimed = d.claims[name]
	return id, claimed
}

// dropClaim forgets that pool pod name serves a sandbox (its kept spec is
// gone or was never written).
func (d *Driver) dropClaim(name string) {
	d.warmMu.Lock()
	defer d.warmMu.Unlock()
	if id, ok := d.claims[name]; ok {
		delete(d.claims, name)
		if d.claimed[id] == name {
			delete(d.claimed, id)
		}
	}
}

// sandboxOf is the sandbox a pod of this worker's serves: its annotation,
// its claim, or its name. false for a parked pod: it is no sandbox yet.
func (d *Driver) sandboxOf(p *Pod) (string, bool) {
	if id := p.Metadata.Annotations[AnnotationSandboxID]; id != "" {
		return id, true
	}
	if isParkName(p.Metadata.Name) {
		// Parked, or a claim whose kept spec cannot be read: either way not
		// listed (as ListManaged leaves out an unreadable kept spec), so
		// reconcile asks Inspect, which answers with an error, never "gone".
		id, _ := d.claimOf(p.Metadata.Name)
		return id, id != ""
	}
	return p.Metadata.Name, true
}

// podFor is the pod of a sandbox's container ref: the pool pod a claim
// gave it when the ref is the sandbox's own ID, else the pod the ref
// names. The service names a sandbox by its container_id, the pod's name
// (podName, a pool pod's, or the legacyPodName of a sandbox an earlier
// release made), so a ref that can be a pod name is taken as one, as it
// is. A ref that cannot is an ID: the name its pod gets now. A caller that
// has the ID alone (a leftover's stub, a row with no container_id) also
// looks under the ID's other names: Inspect and Destroy do, and accept
// there only a pod of that sandbox. Start, Stop and the toolbox never do:
// they are given the container_id, and an ID read as a name could reach
// another sandbox's pod ("a-0" is sandbox "a"'s pod now, and was sandbox
// "a-0"'s before the suffix).
func (d *Driver) podFor(ref string) string {
	ref = strings.TrimSpace(ref)
	d.warmMu.Lock()
	name, ok := d.claimed[ref]
	d.warmMu.Unlock()
	switch {
	case ok:
		return name
	case isPodName(ref):
		return ref
	}
	return podName(ref)
}

// parkedOnly reports a pool pod no create has claimed: no sandbox's to
// stop, destroy or reach.
func (d *Driver) parkedOnly(name string) bool {
	if !isParkName(name) {
		return false
	}
	_, claimed := d.claimOf(name)
	return !claimed
}

// warmSkips counts creates that did not ask the pool, by reason, as
// firecracker's aerolvm_firecracker_warm_skips_total does. An empty queue
// is a pool miss (aerolvm_kubepod_pool_misses_total), not a skip.
var warmSkips = expvar.NewMap("aerolvm_kubepod_warm_skips_total")

// skipWarm records and logs why a create was not served from the pool.
func (d *Driver) skipWarm(reason, sandboxID string) {
	warmSkips.Add(reason, 1)
	d.logger.Info("kubepod create: warm pool skipped", "reason", reason, "sandbox_id", sandboxID)
}

// warmSkipReason is why req cannot take a parked pod, or "": what a
// parked pod is made with that a claim cannot give it.
func (d *Driver) warmSkipReason(req models.CreateSandboxRequest) string {
	switch {
	case d.fenced(req):
		// The fence's second half is the pod's name (the API server keeps
		// one pod per sandbox ID, plan D17); a parked pod has the pool's.
		return "fenced"
	case req.ShouldRecreateOnFailover():
		// Single-node: no fence, but the pod carries the failover
		// annotation a parked pod lacks, so no parked pod is its pod.
		return "failover_recreate"
	case len(req.ContainerCommand) > 0:
		// toolboxd starts the pod's own args; a parked pod has none.
		return "command"
	}
	return ""
}

// errClaimMismatch: the parked pod is not the pod this create would get
// (the gateway's address moved since it was parked, say).
var errClaimMismatch = errors.New("kubepod: the parked pod differs from the pod this create would make")

// warmClaim is a parked pod a create has claimed.
type warmClaim struct {
	name, uid, ip string
	// pod is the claimed pod for the hand-over: its name, UID and rendered
	// spec (no lease: a fenced create never claims).
	pod *Pod
	// live is the API server's view of it, for the create's state.
	live *Pod
}

// tryWarm serves a create from the pool. A miss, a skip, or a parked pod
// that cannot be claimed (nothing of the sandbox reached it) returns
// served false and no error: the create makes its own pod. Once the claim
// has reported the address, the sandbox's state is the gateway's and the
// pod's, and a failure fails the create, as it would a cold one: the pod
// is removed and the claim forgotten.
func (d *Driver) tryWarm(ctx context.Context, req models.CreateSandboxRequest, want *Pod, sandboxID, token string) (*models.SandboxRuntimeState, bool, error) {
	pool := d.warmPool()
	if pool == nil {
		return nil, false, nil
	}
	if reason := d.warmSkipReason(req); reason != "" {
		d.skipWarm(reason, sandboxID)
		return nil, false, nil
	}
	timing := createtiming.From(ctx)
	key := kubepodpool.KeyOf(req, want.Metadata.Annotations[AnnotationRuntime])
	if !pool.HasReady(key) {
		// The pool learns the key, and parks it from the next refill.
		pool.NoteMiss(key)
		d.logger.Info("kubepod create: warm pool miss: no parked pod of this image, runtime and size",
			"sandbox_id", sandboxID, "image", key.Image, "runtime", key.Runtime, "variant", key.Variant)
		timing.RecordStageDesc("kubepod_pool", 0, "miss")
		return nil, false, nil
	}
	slot, err := pool.Acquire(ctx, key, "")
	if err != nil {
		timing.RecordStageDesc("kubepod_pool", 0, "miss")
		return nil, false, nil
	}
	start := time.Now()
	c, err := d.claim(ctx, slot, want, sandboxID)
	if err != nil {
		d.logger.Info("kubepod create: a parked pod could not be claimed; making the sandbox's own pod",
			"sandbox_id", sandboxID, "pod", slot.ContainerID, "error", err)
		warmSkips.Add("claim_failed", 1)
		d.discardSlot(ctx, pool, slot)
		timing.RecordStageDesc("kubepod_pool", time.Since(start), "claim_failed")
		return nil, false, nil
	}
	// The address is attached for this sandbox before the adopt starts its
	// command, as at a cold create; a failed attach starts nothing.
	err = sbruntime.NotifyAddressReady(ctx, c.ip)
	if err == nil {
		err = d.handOverFresh(ctx, c.pod, c.ip, sandboxID, token, req.Env)
	}
	if err != nil {
		sbruntime.NotifyReleasingAddress(ctx, c.ip)
		d.unclaim(ctx, pool, slot, c)
		timing.RecordStageDesc("kubepod_pool", time.Since(start), "adopt_failed")
		return nil, true, err
	}
	timing.RecordStageDesc("kubepod_pool", time.Since(start), "hit")
	st := stateOf(c.live)
	st.SandboxID = sandboxID
	// The service hands this slot's capacity reservation to the sandbox.
	st.AdoptedParkID = slot.ID
	d.logger.Info("kubepod create: served from a parked pod", "sandbox_id", sandboxID, "pod", c.name)
	return st, true, nil
}

// claim binds parked slot to sandboxID: it checks the pod is the one this
// create would get and still runs where it was parked, then records the
// claim (in memory, and as the kept spec that names the sandbox) before
// anything of the sandbox reaches the pod. On an error nothing is bound.
func (d *Driver) claim(ctx context.Context, slot *kubepodpool.ParkedSlot, want *Pod, sandboxID string) (*warmClaim, error) {
	name := slot.ContainerID
	d.warmMu.Lock()
	pp := d.parked[name]
	d.warmMu.Unlock()
	if pp == nil || !pp.ready {
		return nil, fmt.Errorf("kubepod: pod %s is not parked here", name)
	}
	if !sameSandboxPod(pp.spec, want) {
		return nil, fmt.Errorf("%w: %s", errClaimMismatch, name)
	}
	live, err := d.getPod(ctx, name)
	if err != nil {
		return nil, err
	}
	if live.Metadata.UID != pp.uid || live.Metadata.DeletionTimestamp != nil || ended(live) ||
		live.Status == nil || live.Status.Phase != PhaseRunning || live.Status.PodIP != pp.ip {
		return nil, fmt.Errorf("kubepod: parked pod %s no longer runs where it was parked", name)
	}
	if err := d.claimCheck(ctx, name, pp.uid, pp.ip); err != nil {
		return nil, err
	}
	kept := claimedSpec(want, name)
	d.warmMu.Lock()
	if _, taken := d.claimed[sandboxID]; taken || d.parked[name] != pp {
		d.warmMu.Unlock()
		return nil, fmt.Errorf("kubepod: sandbox %s or pod %s was claimed meanwhile", sandboxID, name)
	}
	delete(d.parked, name)
	d.claims[name] = sandboxID
	d.claimed[sandboxID] = name
	d.warmMu.Unlock()
	if err := d.specs.put(kept); err != nil {
		d.dropClaim(name)
		return nil, err
	}
	pod := &Pod{Metadata: ObjectMeta{Name: name, UID: pp.uid, Namespace: d.cfg.Namespace}, Spec: kept.Spec}
	return &warmClaim{name: name, uid: pp.uid, ip: pp.ip, pod: pod, live: live}, nil
}

// unclaim undoes a claim whose attach or adopt failed, as a cold create's
// undo does, and returns once the pod is gone: the claim and its kept spec
// are forgotten, and the pod is removed by its UID. Its capacity is given
// back only once it is gone; a delete that does not land is the pool's to
// retry, holding the reservation until then (and the sweep's).
func (d *Driver) unclaim(ctx context.Context, pool WarmPool, slot *kubepodpool.ParkedSlot, c *warmClaim) {
	d.forget(c.name)
	d.dropClaim(c.name)
	tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), d.undoWait)
	defer cancel()
	if err := d.WarmSpawner().DestroyParked(tctx, slot); err != nil {
		d.logger.Warn("kubepod: the pod of a failed claim is not gone yet; the pool retries its delete", "pod", c.name, "error", err)
		pool.RetainFailedDestroy(slot, err)
		return
	}
	pool.ReleasePark(slot.ID)
}

// freshHandshake is claimCheck: a call over the parked pod's pinned link
// on a new connection, so it is the worker's certificate now that the pod
// checks. A parked pod made before the worker CA or certificate changed
// fails here, before the claim reports its address, and the create goes
// cold instead of failing at the adopt.
func (d *Driver) freshHandshake(ctx context.Context, name, uid, ip string) error {
	l, err := d.link(ctx, name, uid, ip)
	if err != nil {
		return err
	}
	l.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, linkDialTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.base+podtrust.IdentityPath, nil)
	if err != nil {
		return err
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return fmt.Errorf("kubepod: parked pod %s: %w", name, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxIdentityBytes))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("kubepod: parked pod %s answered %d", name, resp.StatusCode)
	}
	return nil
}

// beginCreate marks a create of id as running; false when one already is.
func (d *Driver) beginCreate(id string) bool {
	d.warmMu.Lock()
	defer d.warmMu.Unlock()
	if d.creating[id] {
		return false
	}
	d.creating[id] = true
	return true
}

func (d *Driver) endCreate(id string) {
	d.warmMu.Lock()
	defer d.warmMu.Unlock()
	delete(d.creating, id)
}

// parkedGone drops a parked pod the watch saw end or go (evicted, deleted,
// its node lost): no full Sync lists its address again, so a pod the
// cluster gives that address next is never shut by a parked entry that
// outlived its pod (review of #1557). The slot stays in the pool until a
// create, a reap or a trim finds it dead (parkHandle.Alive); the sweep
// removes the pod if it is still there.
func (d *Driver) parkedGone(name, uid string) {
	if !isParkName(name) {
		return
	}
	d.warmMu.Lock()
	defer d.warmMu.Unlock()
	if pp := d.parked[name]; pp != nil && pp.uid == uid {
		delete(d.parked, name)
	}
}

// claimedSpec is the kept spec of a claimed pool pod: the pod the create
// would have made, under the pool pod's name. A start after a stop makes
// it again from this (rebuild), named the same.
func claimedSpec(want *Pod, name string) *Pod {
	kept := clonePod(want)
	kept.Metadata.Name = name
	// The pool pod's hostname, which a claim does not change.
	kept.Spec.Hostname = podHostname("", name)
	return kept
}

// discardSlot tears down a slot taken from the queue that no create will
// use. In the background: the create goes on cold at once. A teardown that
// fails is the pool's to retry, with the slot's reservation held until the
// pod is gone; the sweep removes it too.
func (d *Driver) discardSlot(ctx context.Context, pool WarmPool, slot *kubepodpool.ParkedSlot) {
	ctx = context.WithoutCancel(ctx)
	go func() {
		tctx, cancel := context.WithTimeout(ctx, d.undoWait)
		defer cancel()
		if err := d.WarmSpawner().DestroyParked(tctx, slot); err != nil {
			pool.RetainFailedDestroy(slot, err)
			return
		}
		pool.ReleasePark(slot.ID)
	}()
}

// clonePod is a deep copy of p, through JSON.
func clonePod(p *Pod) *Pod {
	raw, _ := json.Marshal(p)
	var out Pod
	_ = json.Unmarshal(raw, &out)
	return &out
}

// sameSandboxPod reports whether parked, as the pool rendered it, is the
// pod want (a create's own render) once the sandbox's name and ID are set
// aside (the hostname comes from the name): everything else a claim cannot
// change, from the image and RuntimeClass to the size, the non-root rule,
// the lease and the egress gateway's address, must be the same.
func sameSandboxPod(parked, want *Pod) bool {
	a, b := clonePod(parked), clonePod(want)
	for _, p := range []*Pod{a, b} {
		p.Metadata.Name = ""
		p.Spec.Hostname = ""
		delete(p.Metadata.Labels, LabelWarmPool)
		delete(p.Metadata.Annotations, AnnotationSandboxID)
		for i := range p.Spec.Containers {
			c := &p.Spec.Containers[i]
			env := c.Env[:0]
			for _, e := range c.Env {
				if e.Name != "SB_SANDBOX_ID" {
					env = append(env, e)
				}
			}
			c.Env = env
		}
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

// ParkedAddresses lists the parked pods this worker holds an address for,
// for the egress gateway's full Sync: each is held there shut, so a stale
// entry never covers a parked pod's address (internal/service).
func (d *Driver) ParkedAddresses() []sbruntime.ParkedAddress {
	d.warmMu.Lock()
	defer d.warmMu.Unlock()
	out := make([]sbruntime.ParkedAddress, 0, len(d.parked))
	for name, pp := range d.parked {
		if pp.ip != "" {
			out = append(out, sbruntime.ParkedAddress{ID: name, IP: pp.ip})
		}
	}
	return out
}

// AddressHolders maps each address the pods of this worker's hold to those
// pods' names, from the watch's view; false when there is no live view. A
// pod holds its address from the moment it has one until it ends. A pod
// being deleted still runs its processes there through its grace, so it is
// a holder while it is the address's only pod. Once a pod that is not being
// deleted has the same address, the other is not: the cluster frees an
// address only once its old pod's network is torn down, so that pod no
// longer runs there, though the API may list it, not yet ended, for a
// moment more (M4 PR 10; review of #1557, P3). The service drops a stored
// sandbox from the gateway's Sync, and refuses it an attach, when no holder
// of its address is its own pod (a stale row: its pod ended, the event
// lost, review of #1553), and a parked pod's shut entry likewise (review of
// #1557).
func (d *Driver) AddressHolders() (map[string][]string, bool) {
	pods, live := d.cache.all()
	if !live {
		return nil, false
	}
	running := make(map[string][]string, len(pods))
	leaving := make(map[string][]string)
	for _, p := range pods {
		if !d.owns(p) || p.Status == nil || p.Status.PodIP == "" || ended(p) {
			continue
		}
		ip := p.Status.PodIP
		if p.Metadata.DeletionTimestamp != nil {
			leaving[ip] = append(leaving[ip], p.Metadata.Name)
		} else {
			running[ip] = append(running[ip], p.Metadata.Name)
		}
	}
	for ip, names := range leaving {
		if len(running[ip]) == 0 {
			running[ip] = names
		}
	}
	return running, true
}

// parkedSwept counts pool pods the sweep removed.
var parkedSwept = expvar.NewInt("aerolvm_kubepod_pool_swept_total")

// SweepParked removes this worker's pool pods that are neither parked by
// this process nor claimed: the parked pods of an earlier sandboxd (they
// are found by their label after a restart), and a failed park's or
// claim's pod whose delete did not land. From the watch's live view only,
// so a pass costs no API read; with no view it does nothing.
func (d *Driver) SweepParked(ctx context.Context) int {
	pods, live := d.cache.all()
	if !live {
		return 0
	}
	n := 0
	for _, p := range pods {
		name := p.Metadata.Name
		if !d.owns(p) || p.Metadata.Labels[LabelWarmPool] != "true" || !isParkName(name) ||
			p.Metadata.Annotations[AnnotationSandboxID] != "" || p.Metadata.DeletionTimestamp != nil {
			continue
		}
		d.warmMu.Lock()
		_, parked := d.parked[name]
		_, claimed := d.claims[name]
		d.warmMu.Unlock()
		if parked || claimed {
			continue
		}
		d.detachParked(ctx, name, podIP(p))
		d.forgetLink(name)
		if err := d.client.DeletePod(ctx, d.cfg.Namespace, name, p.Metadata.UID, destroyGrace); err != nil && !isNotFound(err) && !isConflict(err) {
			d.logger.Warn("kubepod: could not remove a leftover warm pod; the next sweep tries again", "pod", name, "error", err)
			continue
		}
		parkedSwept.Add(1)
		n++
	}
	if n > 0 {
		d.logger.Info("kubepod: removed leftover warm pods", "count", n)
	}
	return n
}

// RunParkedSweep sweeps every interval until ctx ends. It runs with the
// pool off too, so the parked pods of a run that had it on are removed.
func (d *Driver) RunParkedSweep(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		d.SweepParked(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (d *Driver) attachParked(ctx context.Context, name, ip string) error {
	d.warmMu.Lock()
	gw := d.parkGW
	d.warmMu.Unlock()
	if gw == nil {
		return nil
	}
	return gw.AttachParked(ctx, name, ip)
}

func (d *Driver) detachParked(ctx context.Context, name, ip string) {
	d.warmMu.Lock()
	gw := d.parkGW
	d.warmMu.Unlock()
	if gw == nil || ip == "" {
		return
	}
	gw.DetachParked(context.WithoutCancel(ctx), name, ip)
}

// WarmSpawner parks and tears down pool pods (dockerpool.Spawner).
func (d *Driver) WarmSpawner() kubepodpool.Spawner { return poolSpawner{d: d} }

type poolSpawner struct{ d *Driver }

// Park makes a pool pod for key and waits until it is parked: running,
// its address held shut at the gateway, and proved to be the pod this
// worker made. Any failure removes the pod.
func (s poolSpawner) Park(ctx context.Context, slotID string, key kubepodpool.Key) (*kubepodpool.ParkedSlot, error) {
	d := s.d
	v, err := kubepodpool.ParseVariant(key.Variant)
	if err != nil {
		return nil, err
	}
	req := models.CreateSandboxRequest{
		Image: key.Image, ImageDigest: key.ImageDigest, Runtime: key.Runtime,
		CPU: float64(v.CPUMilli) / 1000, MemoryMB: v.MemoryMB, DiskGB: v.DiskGB, RequireNonRootUser: v.NonRoot,
	}
	name := parkName(slotID)
	if !isPodName(name) {
		return nil, fmt.Errorf("kubepod: slot %q makes no pod name", slotID)
	}
	p, err := d.render(req, "", name)
	if err == nil {
		err = d.applyEgress(ctx, p)
	}
	if err != nil {
		return nil, err
	}
	pp := &parkedPod{spec: p}
	d.warmMu.Lock()
	d.parked[name] = pp
	d.warmMu.Unlock()
	created, err := d.client.CreatePod(ctx, d.cfg.Namespace, p)
	if err != nil {
		// A create with no answer may have made the pod: no longer parked
		// here, the sweep removes it.
		d.forgetParked(name, pp)
		return nil, err
	}
	uid := created.Metadata.UID
	st, err := d.waitRunning(ctx, name, uid)
	if err == nil {
		d.warmMu.Lock()
		pp.uid, pp.ip = uid, st.ContainerIP
		d.warmMu.Unlock()
		// Shut at the gateway before anything else: from here on a full
		// Sync lists it too (ParkedAddresses).
		err = d.attachParked(ctx, name, st.ContainerIP)
		if err == nil {
			err = d.parkProve(ctx, name, uid, st.ContainerIP)
		}
		if err != nil {
			d.detachParked(ctx, name, st.ContainerIP)
		}
	}
	if err != nil {
		d.undo(ctx, name, uid, false)
		d.forgetParked(name, pp)
		return nil, err
	}
	d.warmMu.Lock()
	pp.ready = true
	d.warmMu.Unlock()
	return &kubepodpool.ParkedSlot{
		ID: slotID, ContainerID: name, ContainerIP: st.ContainerIP, Key: key,
		Handle: parkHandle{d: d, name: name, uid: uid},
	}, nil
}

// forgetParked drops name from the parked pods, if it is still pp.
func (d *Driver) forgetParked(name string, pp *parkedPod) {
	d.warmMu.Lock()
	defer d.warmMu.Unlock()
	if pp == nil || d.parked[name] == pp {
		delete(d.parked, name)
	}
}

// DestroyParked removes a pool pod the pool gives back (reclaimed, idle,
// stale, or dead): its gateway entry first, then the pod. A pod a create
// has claimed is never removed here: it is a sandbox.
func (s poolSpawner) DestroyParked(ctx context.Context, slot *kubepodpool.ParkedSlot) error {
	d := s.d
	name := slot.ContainerID
	if _, claimed := d.claimOf(name); claimed {
		return nil
	}
	uid := ""
	if h, ok := slot.Handle.(parkHandle); ok {
		uid = h.uid
	}
	if !slot.TeardownRetry {
		d.forgetParked(name, nil)
		d.detachParked(ctx, name, slot.ContainerIP)
		d.forgetLink(name)
	}
	err := d.client.DeletePod(ctx, d.cfg.Namespace, name, uid, destroyGrace)
	switch {
	case isNotFound(err) || isConflict(err):
		return nil
	case err != nil:
		return err
	}
	return d.waitGone(ctx, name, uid, d.cfg.StopTimeout)
}

// parkHandle is a parked slot's handle: alive while the watch shows its
// pod running.
type parkHandle struct {
	d         *Driver
	name, uid string
}

// Alive reads the watch's view only (the pool asks under its lock). With
// no live view it says yes: the claim reads the pod itself.
func (h parkHandle) Alive() bool {
	p, found, live := h.d.cache.lookup(h.name)
	if !live {
		return true
	}
	return found && p.Metadata.UID == h.uid && p.Metadata.DeletionTimestamp == nil &&
		p.Status != nil && p.Status.Phase == PhaseRunning
}

// Adopt is refused: a parked pod is adopted by the driver's claim, over
// its pinned link, never through the pool.
func (parkHandle) Adopt(context.Context, string, string, string) error {
	return errors.New("kubepod: a parked pod is adopted by the driver's claim")
}

func (parkHandle) Close() error { return nil }
