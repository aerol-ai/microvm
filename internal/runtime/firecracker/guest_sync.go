package firecracker

// guest_sync.go gets a guest's writes onto its disks before Stop pauses it,
// when the guest could not freeze its root filesystem
// (plans/firecracker-v1.18-kvm.md §4.3, D5).
//
// Freezing flushes the disk (freezeForStop). Two kinds of guest cannot
// freeze: one whose root is a template's writable overlay
// (guestFlushRootOverlay), and one whose agent predates freeze_fs
// (guestFlushUnsupported). For them, Stop has so far relied on the saved
// memory, which holds every write not yet on the disk. A start that cannot
// restore that memory (a snapshot format the node's Firecracker cannot
// load) boots fresh from the kept disks and would lose those writes. So,
// before the pause:
//
//   - an agent from this release on syncs by itself before it refuses an
//     overlay-root freeze, and its answer says so (cmd/toolboxd
//     errRootOverlaySynced): guestSyncDone, no extra call;
//   - an older agent gets `sync` over its exec API (POST /process/execute)
//     at the guest's address, with the sandbox's token, bounded by
//     guestWaitBudget. The service hands both over on the Stop's context
//     (runtime.WithGuestAgent); the token is used for this one request and
//     never written down.
//
// A guest that froze (guestFlushDone) or whose freeze failed
// (guestFlushFailed: the agent synced before it tried) gets neither, so the
// stop of a guest that can freeze is unchanged. The sync never fails a
// Stop: it records how it went, and the Stop goes on.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/toolboxwire"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/toolboxhttp"
)

// guestSync is how a guest that could not freeze its disk synced it before
// the pause. Empty for a guest that froze, or whose freeze failed.
type guestSync string

const (
	// guestSyncDone: the guest's writes reached its disks before the
	// pause, but for any made between the sync and the pause.
	guestSyncDone guestSync = "done"
	// guestSyncFailed: the sync was sent and did not finish: no shell or
	// no sync program in the guest, an error, or the time ran out.
	guestSyncFailed guestSync = "failed"
	// guestSyncSkipped: no sync was sent; guestSyncReason says why.
	guestSyncSkipped guestSync = "skipped"
)

// guestSyncReason says why a sync was skipped, so the upgrade's pre-step
// (plan §4.3) and an operator can tell a stop that would sync next time
// from one that would not.
type guestSyncReason string

const (
	// guestSyncNoAgent: the stop had no address or token for the guest's
	// agent (a rollback stop after a failed start). A stop through the
	// service carries both.
	guestSyncNoAgent guestSyncReason = "no_agent"
	// guestSyncNotTheVM: the sandbox's recorded address is not its VM's,
	// so the token went to no one. Another stop does the same until the
	// record is fixed.
	guestSyncNotTheVM guestSyncReason = "not_the_vm"
	// guestSyncNoTime: the stop's caller left too little time
	// (guestWaitBudget). A stop with more time syncs.
	guestSyncNoTime guestSyncReason = "no_time"
)

// guestSyncRecord is what the manifest records of the sync.
type guestSyncRecord struct {
	sync   guestSync
	reason guestSyncReason
}

// rootOverlaySynced is in the answer of an agent that synced its disks
// before it refused freeze_fs on an overlay root (cmd/toolboxd
// errRootOverlaySynced), which takes it from the same place.
const rootOverlaySynced = toolboxwire.RootOverlaySynced

// guestSyncCommand is the whole command the exec runs: a constant, never
// built from anything a request or a guest supplies. Command, not Argv,
// because the agents this is for predate Argv.
const guestSyncCommand = "sync"

// guestExecPath is the agent's exec route (cmd/toolboxd handleExec).
const guestExecPath = "/process/execute"

// guestSyncExecTimeout caps the exec, as guestSyncTimeout caps a freeze.
// A var so tests need not wait a minute.
var guestSyncExecTimeout = guestSyncTimeout

// guestWaitFloor is the least time worth giving a wait on the guest at
// Stop. The exec's bound reaches the agent in whole seconds
// (timeout_seconds), so the agent cannot be held to less than one; and a
// freeze or sync that has any data to write rarely ends sooner, so a
// shorter try would only take time from the pause. A var for tests.
var guestWaitFloor = time.Second

// guestWaitBudget is how long a KVM stop may wait on the guest: limit, or
// half of what the stop's context has left when the wait starts, if that
// is less. Each wait leaves the other half to what comes after it, so the
// pause and the snapshot always keep time. A wait that ran to the caller's
// deadline would fail the pause, and with it the stop, with the VM left
// running. ok is false when the budget is under guestWaitFloor: then that
// wait is not started.
//
// Every wait on the guest at a KVM stop (stopToSandboxSnapshot), in order:
//
//	wait                        cap                         cut, or under the floor
//	pre_snapshot                2 s (defaultVsockOpTimeout) sessions may not have written their recordings; the stop goes on
//	freeze_fs                   1 min (guestSyncTimeout)    guest_flush=failed, then the thaw below; under the floor, neither is sent
//	thaw_fs after a cut freeze  10 s (guestThawTimeout)     one try; an error, no answer, or under the floor: thaw_owed, lifted at Start
//	sync exec (guest_sync.go)   1 min (guestSyncExecTimeout) guest_sync=failed; under the floor, skipped with no_time
//
// Not on it: the thaw after the stop has failed (thawGuest: three tries of
// 10 s on a fresh context), because the sandbox then runs on and must be
// able to write; and a Nitro stop, which keeps its minute for the freeze
// because it cannot end without one. The rest of the stop is the host's
// own work (the pause, the snapshot, the disk copy, the VMM's shutdown),
// and Driver.Stop's gate, which waits for an export of the running VM and
// ends with the context.
//
// The price: under a deadline, a freeze that would have ended between half
// and all of the time left now ends unflushed (guest_flush=failed) where
// it would have ended done. Before, a freeze still running at the deadline
// failed the stop. The upgrade's pre-step picks up failed stops.
func guestWaitBudget(ctx context.Context, limit time.Duration) (budget time.Duration, ok bool) {
	budget = limit
	if deadline, has := ctx.Deadline(); has {
		budget = min(budget, time.Until(deadline)/2)
	}
	return budget, budget >= guestWaitFloor
}

// guestExecClient sends the exec on the toolbox transport, which keeps no
// connection between calls. The context bounds the call.
var guestExecClient = &http.Client{Transport: toolboxhttp.Transport}

// syncUnfrozenGuest has a guest that could not freeze sync its disks, and
// reports how that went; see guest_sync.go. guestIP is the address of the
// VM's own TAP: the token goes nowhere else.
func (d *Driver) syncUnfrozenGuest(ctx context.Context, sandboxID, guestIP string, flush guestFlush, agentSynced bool) guestSyncRecord {
	switch flush {
	case guestFlushRootOverlay, guestFlushUnsupported:
	default:
		return guestSyncRecord{}
	}
	if agentSynced {
		return guestSyncRecord{sync: guestSyncDone}
	}
	skipped := func(reason guestSyncReason) guestSyncRecord {
		return guestSyncRecord{sync: guestSyncSkipped, reason: reason}
	}
	agent := runtime.GuestAgentFrom(ctx)
	if strings.TrimSpace(agent.Address) == "" || agent.Token == "" {
		d.logger.Info("firecracker stop: no agent address or token for this stop; the guest's disks were not synced before the pause",
			"sandbox_id", sandboxID, "guest_flush", flush)
		return skipped(guestSyncNoAgent)
	}
	if strings.TrimSpace(agent.Address) != guestIP {
		// The row names another address than the VM's TAP: send the
		// token to no one rather than to whoever has that address.
		d.logger.Warn("firecracker stop: the sandbox's recorded address is not its VM's; the guest's disks were not synced before the pause",
			"sandbox_id", sandboxID, "recorded", agent.Address, "vm", guestIP)
		return skipped(guestSyncNotTheVM)
	}
	wait, ok := guestWaitBudget(ctx, guestSyncExecTimeout)
	if !ok {
		d.logger.Warn("firecracker stop: too little time left to sync the guest's disks before the pause; the stop goes on",
			"sandbox_id", sandboxID, "guest_flush", flush, "budget", wait)
		return skipped(guestSyncNoTime)
	}
	start := time.Now()
	if err := execGuestSync(ctx, d.guestToolboxAddr(guestIP), agent.Token, wait); err != nil {
		d.logger.Warn("firecracker stop: the guest's disks could not be synced before the pause; the stop goes on",
			"sandbox_id", sandboxID, "guest_flush", flush, "budget", wait, "error", err)
		return guestSyncRecord{sync: guestSyncFailed}
	}
	d.logger.Info("firecracker stop: synced the guest's disks before the pause",
		"sandbox_id", sandboxID, "guest_flush", flush, "took", time.Since(start))
	return guestSyncRecord{sync: guestSyncDone}
}

// execGuestSync runs guestSyncCommand through the agent at addr, for at
// most wait. Only a finished run that exited 0 counts.
func execGuestSync(ctx context.Context, addr, token string, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	// The agent kills the command at the same bound, rounded down to its
	// whole seconds, so nothing is left running in the guest when this
	// gives up.
	body, _ := json.Marshal(models.ExecRequest{
		Command:        guestSyncCommand,
		TimeoutSeconds: max(1, int(wait/time.Second)),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+guestExecPath, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("exec sync: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := guestExecClient.Do(req)
	if err != nil {
		return fmt.Errorf("exec sync: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return fmt.Errorf("exec sync: read the answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		// No shell in the guest answers 500 with the agent's reason.
		return fmt.Errorf("exec sync: the agent answered %d: %q", resp.StatusCode, guestText(raw))
	}
	var result models.ExecResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return fmt.Errorf("exec sync: decode the answer: %w", err)
	}
	switch {
	case result.TimedOut:
		return fmt.Errorf("exec sync: timed out in the guest")
	case result.ExitCode != 0:
		return fmt.Errorf("exec sync: exit %d: %q", result.ExitCode, guestText([]byte(result.Stderr)))
	}
	return nil
}

// guestTextLimit caps the guest's words in a host log line.
const guestTextLimit = 200

// guestText is the start of a guest's answer for a host log line: its
// first line, at most guestTextLimit bytes. The guest writes it, so the
// caller quotes it (%q), and the guest can neither start a line of its own
// in the log nor fill it.
func guestText(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > guestTextLimit {
		s = s[:guestTextLimit]
	}
	return s
}
