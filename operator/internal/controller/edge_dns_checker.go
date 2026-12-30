package controller

import (
	"context"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// EdgeDNSChecker runs the edge's DNS lookups off the reconcile worker
// (review of #1940, P2-3). The aerolcluster controller has one worker, and
// the plan's shared trial operator (ER18) serves many cells with it: a
// lookup there, up to edgeDNSTimeout when DNS is down, would hold up every
// cell's servers, workers and upgrades. Here a pass only says what it
// wants checked (want) and copies the last answer into its conditions;
// this runnable looks things up on its own ticker, a few at a time.
//
// Each check is keyed by its cluster and kind, and its answer is kept with
// the inputs it was made from: when the inputs change (another domain,
// load balancer, login or nameserver), the old answer is not shown for
// the new ones. A check is redone each edgeDNSInterval while it passes,
// and each edgeDNSRetry while it does not, so a record that was fixed
// shows soon after the resolver's negative cache lets it through. A check
// no pass has asked for in edgeDNSForgetAfter is dropped, so a cluster
// deleted while the operator was down leaves nothing behind.
type EdgeDNSChecker struct {
	// Workers is how many checks run at once (default 4).
	Workers int
	// Resolver answers every check when set (tests). Otherwise a check
	// asks its nameservers, or systemResolver.
	Resolver edgedns.Resolver
	// Now is the clock (tests).
	Now func() time.Time

	mu   sync.Mutex
	jobs map[dnsJobKey]*dnsJob
}

// dnsJobKey names one check: a cluster and which of its checks.
type dnsJobKey struct {
	cluster types.NamespacedName
	kind    string
}

const (
	dnsJobRecords   = "records"
	dnsJobChallenge = "challenge"
	// The edge report's lookup of an AWS network load balancer's name
	// (edge_state_report.go).
	dnsJobLBAddresses = "lb-addresses"
)

// dnsJob is one check: what to look up, and the last answer.
type dnsJob struct {
	inputs      string // what run depends on, as a key
	nameservers []string
	run         func(context.Context, edgedns.Resolver) edgedns.Result
	wanted      time.Time
	running     bool

	resultFor string // the inputs res was made from
	res       edgedns.Result
	at        time.Time
	// oks is how many answers in a row for resultFor were OK, each from
	// its own lookup: a pass that reads one answer twice counts it once.
	oks int
}

// The checker's pacing. Variables so tests can shorten them.
var (
	edgeDNSRetry       = 15 * time.Second
	edgeDNSTick        = 2 * time.Second
	edgeDNSForgetAfter = 10 * time.Minute
)

func (d *EdgeDNSChecker) now() time.Time {
	if d.Now == nil {
		return time.Now()
	}
	return d.Now()
}

// want registers check key with its inputs and returns the last answer
// made from those same inputs, if there is one. It never looks anything up.
func (d *EdgeDNSChecker) want(key dnsJobKey, inputs string, nameservers []string, run func(context.Context, edgedns.Resolver) edgedns.Result) (edgedns.Result, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.jobs == nil {
		d.jobs = map[dnsJobKey]*dnsJob{}
	}
	j := d.jobs[key]
	if j == nil {
		j = &dnsJob{}
		d.jobs[key] = j
	}
	j.inputs, j.nameservers, j.run, j.wanted = inputs, nameservers, run, d.now()
	if j.resultFor != inputs {
		return edgedns.Result{}, false
	}
	return j.res, true
}

// oksInARow is how many of check key's answers for inputs were OK in a
// row, the last one included: 0 when the last was not OK, or was made from
// other inputs.
func (d *EdgeDNSChecker) oksInARow(key dnsJobKey, inputs string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if j := d.jobs[key]; j != nil && j.resultFor == inputs {
		return j.oks
	}
	return 0
}

// drop forgets one check.
func (d *EdgeDNSChecker) drop(key dnsJobKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.jobs, key)
}

// forget drops every check of a cluster.
func (d *EdgeDNSChecker) forget(cluster types.NamespacedName) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k := range d.jobs {
		if k.cluster == cluster {
			delete(d.jobs, k)
		}
	}
}

// Start runs the checks until ctx ends: a manager.Runnable, so it runs on
// the leader only, as the reconcile does.
func (d *EdgeDNSChecker) Start(ctx context.Context) error {
	t := time.NewTicker(edgeDNSTick)
	defer t.Stop()
	for {
		d.runDue(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// runDue runs every check that is due, at most Workers at once, and
// returns when they are done. It drops checks no pass wants any more.
func (d *EdgeDNSChecker) runDue(ctx context.Context) {
	now := d.now()
	type due struct {
		key    dnsJobKey
		inputs string
		ns     []string
		run    func(context.Context, edgedns.Resolver) edgedns.Result
	}
	var todo []due
	d.mu.Lock()
	for k, j := range d.jobs {
		every := edgeDNSInterval
		if !j.res.OK {
			every = edgeDNSRetry
		}
		switch {
		case now.Sub(j.wanted) > edgeDNSForgetAfter:
			delete(d.jobs, k)
		case j.running || (j.resultFor == j.inputs && now.Sub(j.at) < every):
		default:
			j.running = true
			todo = append(todo, due{k, j.inputs, j.nameservers, j.run})
		}
	}
	d.mu.Unlock()
	workers := d.Workers
	if workers <= 0 {
		workers = 4
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, t := range todo {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			res := d.check(ctx, t.ns, t.run)
			d.mu.Lock()
			defer d.mu.Unlock()
			// A check dropped meanwhile (its cluster was deleted) stays
			// dropped.
			if j := d.jobs[t.key]; j != nil {
				switch {
				case !res.OK:
					j.oks = 0
				case j.resultFor == t.inputs:
					j.oks++
				default:
					j.oks = 1
				}
				j.running, j.resultFor, j.res, j.at = false, t.inputs, res, d.now()
			}
		}()
	}
	wg.Wait()
}

// check runs one check with its own deadline, through its nameservers.
func (d *EdgeDNSChecker) check(ctx context.Context, nameservers []string, run func(context.Context, edgedns.Resolver) edgedns.Result) edgedns.Result {
	r := d.Resolver
	if r == nil {
		if len(nameservers) == 0 {
			r = systemResolver
		} else {
			var err error
			if r, err = edgedns.NewResolver(nameservers); err != nil {
				return edgedns.Result{Reason: edgedns.LookupFailed, Message: "edge.dnsCheck.nameservers: " + err.Error()}
			}
		}
	}
	lctx, cancel := context.WithTimeout(ctx, edgeDNSTimeout)
	defer cancel()
	res := run(lctx, r)
	log.FromContext(ctx).V(1).Info("edge DNS check", "reason", res.Reason, "ok", res.OK)
	return res
}
