package upgradewire

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// The upgrade pre-step (plans/firecracker-v1.18-kvm.md §4.3, D5). A KVM
// stop from before Release A may not have its guest's writes on its kept
// disks: the memory snapshot holds them. A Firecracker that cannot load
// that snapshot boots the sandbox fresh from the disks (D2), and the
// writes would be lost. So, before an upgrade replaces anything, the node
// starts and stops each such sandbox once, while the old Firecracker is
// still installed: the new stop syncs the disks. It runs on every upgrade.
// Its routes are for operators and the CLI only; no SDK has a method for
// them (D5).
const (
	// NodeUpgradePreparePath: POST starts a run on this node
	// (UpgradePrepareRequest) and answers 202 with its status. A node runs
	// one at a time: while one runs, a POST answers 200 with that run's
	// status and starts nothing, and so does a POST with the op of the
	// latest run, running or done, unless that run left sandboxes or
	// could not run (Unfinished): then the POST starts a new run with
	// that op for the rest. GET answers the latest run, 404 when
	// none has run since sandboxd started. Unlike NodeUpgradePath it
	// answers in cluster mode too: `sandboxd upgrade node` calls it at the
	// node's local admin URL before it stops sandboxd.
	NodeUpgradePreparePath = "/v1/node/upgrade-prepare"
	// ClusterNodeUpgradePrepareSuffix: POST and GET
	// /v1/cluster/nodes/{id}/upgrade-prepare do the same on node {id}. A
	// server sends the call to that node; the node acts on its own
	// sandboxes only. The Kubernetes operator calls it before it swaps a
	// worker's image. A 404 is a node that is not running, or a server or
	// node from before the route: nothing to wait for.
	ClusterNodeUpgradePrepareSuffix = "/upgrade-prepare"
)

// ClusterNodeUpgradePreparePath is the cluster route for node id. id is
// put in the path as it is: node IDs are DNS-label-like names.
func ClusterNodeUpgradePreparePath(id string) string {
	return "/v1/cluster/nodes/" + id + ClusterNodeUpgradePrepareSuffix
}

// DefaultUpgradePrepareBudget is the budget of a run whose request names
// none: a quarter of DefaultNodeTimeout, what a default cluster rollout
// gives it (UpgradePrepareBudgetFor).
const DefaultUpgradePrepareBudget = DefaultNodeTimeout / 4

// UpgradePrepareBudgetFor is the budget an upgrade gives the pre-step: a
// quarter of its node timeout. In a cluster rollout the pre-step runs
// inside that timeout (the node must be healthy again within it), next to
// the stop, the swap and the health wait. Zero or less is the default
// timeout's quarter.
func UpgradePrepareBudgetFor(nodeTimeout time.Duration) time.Duration {
	if nodeTimeout <= 0 {
		return DefaultUpgradePrepareBudget
	}
	return nodeTimeout / 4
}

// Run states.
const (
	PrepareRunning = "running"
	PrepareDone    = "done"
)

// UpgradePrepareRequest is the body of POST NodeUpgradePreparePath and of
// the cluster route. It names no sandboxes: a node acts on all of its own
// that need it, and on no one else's.
type UpgradePrepareRequest struct {
	// Budget bounds the run, as a Go duration ("2m30s"). Empty is
	// DefaultUpgradePrepareBudget. No sandbox is started once it has run
	// out; the one in hand is still stopped again. The rest boot fresh at
	// their next start after the swap, from disks that may lack their
	// latest writes (D13).
	Budget string `json:"budget,omitempty"`
	// Op names the run. A POST with the op of the latest run answers that
	// run and starts nothing, so a retried call never starts a second one;
	// a run that was Unfinished is the exception, and a new run does the
	// rest. Empty makes one up.
	Op string `json:"op,omitempty"`
}

// opRe is the shape of an op: a release version fits ("swap-v0.7.12").
var opRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ErrBadUpgradePrepareRequest marks a request the caller got wrong: 400.
var ErrBadUpgradePrepareRequest = errors.New("bad upgrade prepare request")

// Check validates r and returns its budget.
func (r UpgradePrepareRequest) Check() (time.Duration, error) {
	if r.Op != "" && !opRe.MatchString(r.Op) {
		return 0, fmt.Errorf("%w: op %q: use up to 64 letters, digits, '.', '_' or '-'", ErrBadUpgradePrepareRequest, r.Op)
	}
	b := strings.TrimSpace(r.Budget)
	if b == "" {
		return DefaultUpgradePrepareBudget, nil
	}
	d, err := time.ParseDuration(b)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%w: budget %q is not a positive duration", ErrBadUpgradePrepareRequest, r.Budget)
	}
	return d, nil
}

// UpgradePrepareStatus is one run, as the routes answer it. The counts add
// up to Found once the run is done.
type UpgradePrepareStatus struct {
	Op    string `json:"op"`
	State string `json:"state"`
	// Budget is the run's budget, as a Go duration.
	Budget     string     `json:"budget"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	// Found counts this node's stopped KVM sandboxes whose stop did not
	// flush their guest's writes to their disks, when the run began, but
	// for those in AlreadyTried.
	Found int `json:"found"`
	// AlreadyTried: an earlier run of this sandboxd started and stopped
	// them (or could not start them), and their stop still did not flush.
	// They are not tried again, so a second run starts nothing.
	AlreadyTried int `json:"already_tried,omitempty"`
	// Flushed: started and stopped again; the new stop flushed.
	Flushed int `json:"flushed"`
	// Unflushed: started and stopped again, but the new stop did not
	// flush either (a guest that cannot sync). This node does not try
	// that stop again.
	Unflushed int `json:"unflushed"`
	// Skipped: not started. Its user started it meanwhile, it is gone, a
	// stop of its own flushed it since the run began, or a start would
	// change more than its disks (held by a move, waiting for a restart on
	// failure, suspended by the fleet, its program exited, confidential).
	Skipped int `json:"skipped"`
	// Failed: the start or the stop failed (Failures says why). A start
	// that failed leaves the sandbox stopped as it was, its VM stopped
	// again if the start had begun it.
	Failed int `json:"failed"`
	// Left: not reached before the budget ran out, sandboxd began to
	// stop (BudgetEnded says which), or RunError ended the run.
	// LeftSandboxes names the first MaxUpgradePrepareLeft of them.
	Left          int      `json:"left"`
	LeftSandboxes []string `json:"left_sandboxes,omitempty"`
	BudgetEnded   bool     `json:"budget_ended,omitempty"`
	// RunError ended the run before any sandbox: the node could not list
	// its sandboxes, or, in a cluster, read which of them it owns.
	RunError string `json:"run_error,omitempty"`
	// Current is the sandbox in hand, while the run goes on.
	Current string `json:"current,omitempty"`
	// Failures names the first MaxUpgradePrepareFailures failed sandboxes.
	Failures []UpgradePrepareFailure `json:"failures,omitempty"`
}

// MaxUpgradePrepareFailures bounds Failures, so a node with many failed
// sandboxes answers a small status.
const MaxUpgradePrepareFailures = 20

// MaxUpgradePrepareLeft bounds LeftSandboxes, for the same reason.
const MaxUpgradePrepareLeft = 20

// UpgradePrepareFailure is one sandbox the run could not flush.
type UpgradePrepareFailure struct {
	SandboxID string `json:"sandbox_id"`
	Error     string `json:"error"`
	// Running: its VM may still run. The start began it and the stop
	// failed twice.
	Running bool `json:"running,omitempty"`
}

// Unfinished reports whether a done run did not reach every sandbox: it
// left some, or could not run. A POST with its op starts a new run, which
// tries what is left and nothing the run already tried.
func (s UpgradePrepareStatus) Unfinished() bool {
	return s.State == PrepareDone && (s.Left > 0 || s.RunError != "")
}

// Summary is the one-line account the upgrader and the CLI print.
func (s UpgradePrepareStatus) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d stopped sandboxes needed a flush: %d flushed, %d still unflushed, %d skipped, %d failed, %d left",
		s.Found, s.Flushed, s.Unflushed, s.Skipped, s.Failed, s.Left)
	if s.AlreadyTried > 0 {
		fmt.Fprintf(&b, "; %d already tried", s.AlreadyTried)
	}
	if len(s.LeftSandboxes) > 0 {
		fmt.Fprintf(&b, "; left: %s", strings.Join(s.LeftSandboxes, ", "))
		if more := s.Left - len(s.LeftSandboxes); more > 0 {
			fmt.Fprintf(&b, " and %d more", more)
		}
	}
	if s.BudgetEnded {
		fmt.Fprintf(&b, " (the %s budget ran out)", s.Budget)
	}
	if s.RunError != "" {
		fmt.Fprintf(&b, " (%s)", s.RunError)
	}
	return b.String()
}
