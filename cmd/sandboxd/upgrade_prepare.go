package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The upgrade pre-step (plans/firecracker-v1.18-kvm.md §4.3): before an
// upgrade stops sandboxd, the running sandboxd starts and stops each of its
// stopped KVM sandboxes whose stop did not flush their disks, so the new
// stop does. The work is the daemon's (POST and GET
// /v1/node/upgrade-prepare at its local admin URL); this file asks for it:
//
//   - `sandboxd upgrade node` runs it as the first half of its BeforeStop
//     hook, before serverStopGuard: the guard hands off leadership and
//     checks quorum right before the stop, not minutes earlier. It never
//     fails the upgrade: a sandboxd too old to have the route (404), one
//     that does not answer, a run that fails or outlasts its wait are all
//     printed, and the upgrade goes on. What it did not reach boots fresh
//     after the swap (D13).
//   - `sandboxd upgrade prepare` runs it alone, for a playbook (Ansible)
//     or an operator, and waits for it.

const upgradePrepareCommand = "prepare"

// upgradePrepareMarker starts the command's usage text: a playbook looks
// for it in a binary to know the command is there.
const upgradePrepareMarker = "usage: sandboxd upgrade prepare"

const upgradePrepareUsage = upgradePrepareMarker + ` [--budget <dur>] [--op <id>] [--env-file <path>] [-o text|json]

Asks the running sandboxd to start and stop, one at a time, each stopped
Firecracker sandbox on KVM whose last stop did not flush its disks, so the
new stop does, and waits for it. An upgrade does this by itself before it
stops sandboxd; run this first when you replace the binaries another way.
Each such sandbox runs for a few seconds. Its stop reason, wake setting and
idle timer are kept. A sandbox not reached in the budget starts fresh from
its disks after the upgrade, and may lose its last writes.

  --budget <dur>     stop starting sandboxes after <dur> (default 2m30s)
  --op <id>          the run's ID; a repeated ID answers with that run
  --env-file <path>  the node's env file (default /etc/sandboxd/sandboxd.env);
                     cluster.env and then local.env beside it are read after
                     it, as systemd loads them for sandboxd; a later file wins
  -o text|json       output; json prints the run's status

Exit status: 0 when the run ended (its counts say what it did), 1 when it
could not run or did not end in time, 2 for a usage error.
`

// Seams for tests: how often the run is read, how long past its budget a
// caller waits for it, and the client of the local daemon.
var (
	prepareWaitPoll  = 2 * time.Second
	prepareWaitGrace = 2 * time.Minute
	newPrepareAPI    = func(e stopGuardEnv) prepareAPI {
		return &localAPI{base: e.apiURL, pat: e.pat, http: &http.Client{Timeout: stopGuardTimeout}}
	}
)

// prepareAPI is the local daemon's pre-step routes.
type prepareAPI interface {
	StartPrepare(ctx context.Context, req upgradewire.UpgradePrepareRequest) (upgradewire.UpgradePrepareStatus, error)
	PrepareStatus(ctx context.Context) (upgradewire.UpgradePrepareStatus, error)
}

// errPrepareUnsupported is a sandboxd from before the route.
var errPrepareUnsupported = errors.New("the running sandboxd has no upgrade pre-step (an older version)")

func (a *localAPI) StartPrepare(ctx context.Context, req upgradewire.UpgradePrepareRequest) (upgradewire.UpgradePrepareStatus, error) {
	var st upgradewire.UpgradePrepareStatus
	err := a.do(ctx, http.MethodPost, upgradewire.NodeUpgradePreparePath, req, &st)
	if ae := (*localAPIError)(nil); errors.As(err, &ae) && ae.code == http.StatusNotFound {
		return st, fmt.Errorf("%w: %v", errPrepareUnsupported, err)
	}
	return st, err
}

func (a *localAPI) PrepareStatus(ctx context.Context) (upgradewire.UpgradePrepareStatus, error) {
	var st upgradewire.UpgradePrepareStatus
	return st, a.do(ctx, http.MethodGet, upgradewire.NodeUpgradePreparePath, nil, &st)
}

// runPrepare starts a run (or joins the one running) and waits for it to
// end, up to its budget and prepareWaitGrace after: the sandbox in hand
// when the budget ends is still stopped again. A run still going then is
// returned with an error; sandboxd's shutdown stops it before its next
// sandbox.
func runPrepare(ctx context.Context, api prepareAPI, req upgradewire.UpgradePrepareRequest, out io.Writer) (upgradewire.UpgradePrepareStatus, error) {
	budget, err := req.Check()
	if err != nil {
		return upgradewire.UpgradePrepareStatus{}, err
	}
	st, err := api.StartPrepare(ctx, req)
	if err != nil {
		return st, err
	}
	if d, perr := time.ParseDuration(st.Budget); perr == nil && d > budget {
		// A run already going, with a larger budget of its own.
		budget = d
	}
	fmt.Fprintf(out, "upgrade pre-step %s: %s, budget %s\n", st.Op, st.State, st.Budget)
	deadline := time.Now().Add(budget + prepareWaitGrace)
	lastReadErr := ""
	for st.State != upgradewire.PrepareDone {
		if !time.Now().Before(deadline) {
			return st, fmt.Errorf("upgrade pre-step %s still running after %s: %s", st.Op, budget+prepareWaitGrace, st.Summary())
		}
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-time.After(prepareWaitPoll):
		}
		next, err := api.PrepareStatus(ctx)
		if err != nil {
			// One read that failed is not the end of the run. The same
			// failure again is not printed again: reads repeat every
			// prepareWaitPoll.
			if msg := err.Error(); msg != lastReadErr {
				fmt.Fprintf(out, "upgrade pre-step: status not read: %v\n", err)
				lastReadErr = msg
			}
			continue
		}
		lastReadErr = ""
		st = next
	}
	return st, nil
}

// printPrepare writes the run's account.
func printPrepare(out io.Writer, st upgradewire.UpgradePrepareStatus) {
	fmt.Fprintf(out, "upgrade pre-step %s: %s\n", st.Op, st.Summary())
	for _, f := range st.Failures {
		state := "stopped as it was"
		if f.Running {
			state = "left running"
		}
		fmt.Fprintf(out, "  %s (%s): %s\n", f.SandboxID, state, f.Error)
	}
}

// prepareBeforeStop is the first half of `sandboxd upgrade node`'s
// BeforeStop hook. It always returns nil: the pre-step never ends an
// upgrade. The upgrader calls the hook only when sandboxd was running.
func prepareBeforeStop(paths nodeupgrade.Paths, out io.Writer, req nodeupgrade.Request) func(context.Context, bool) error {
	return func(ctx context.Context, _ bool) error {
		preq := upgradewire.UpgradePrepareRequest{Op: req.Op}
		if req.PrepareBudget > 0 {
			preq.Budget = req.PrepareBudget.String()
		}
		st, err := runPrepare(ctx, newPrepareAPI(readStopGuardEnv(paths.EnvFile)), preq, out)
		if err != nil {
			fmt.Fprintf(out, "warning: upgrade pre-step: %v; going on: a stopped sandbox it did not flush starts fresh from its disks after the upgrade\n", err)
			return nil
		}
		printPrepare(out, st)
		return nil
	}
}

// beforeStopSteps runs each hook in turn and stops at the first error.
func beforeStopSteps(steps ...func(context.Context, bool) error) func(context.Context, bool) error {
	return func(ctx context.Context, allowDowntime bool) error {
		for _, step := range steps {
			if err := step(ctx, allowDowntime); err != nil {
				return err
			}
		}
		return nil
	}
}

// runUpgradePrepare is `sandboxd upgrade prepare`.
func runUpgradePrepare(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sandboxd upgrade prepare", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	budget := fs.Duration("budget", 0, "")
	op := fs.String("op", "", "")
	envFile := fs.String("env-file", nodeupgrade.DefaultEnvFile, "")
	output := fs.String("o", "text", "")
	fs.StringVar(output, "output", "text", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, upgradePrepareUsage)
			return 0
		}
		fmt.Fprintf(stderr, "sandboxd upgrade prepare: %v\n%s", err, upgradePrepareUsage)
		return 2
	}
	req := upgradewire.UpgradePrepareRequest{Op: *op}
	if *budget != 0 {
		req.Budget = budget.String()
	}
	usage := func(msg string) int {
		fmt.Fprintf(stderr, "sandboxd upgrade prepare: %s\n%s", msg, upgradePrepareUsage)
		return 2
	}
	switch {
	case fs.NArg() > 0:
		return usage(fmt.Sprintf("unexpected argument %q", fs.Arg(0)))
	case *output != "text" && *output != "json":
		return usage(fmt.Sprintf("-o must be text or json, got %q", *output))
	}
	if _, err := req.Check(); err != nil {
		return usage(err.Error())
	}
	progress := stdout
	if *output == "json" {
		progress = stderr
	}
	ctx, cancel := upgradeSignalContext()
	defer cancel()
	st, err := runPrepare(ctx, newPrepareAPI(readStopGuardEnv(*envFile)), req, progress)
	if *output == "json" && st.Op != "" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sandboxd upgrade prepare: %v\n", err)
		return 1
	}
	if *output == "text" {
		printPrepare(stdout, st)
	}
	return 0
}
