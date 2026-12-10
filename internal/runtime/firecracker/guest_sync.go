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
//     guestSyncTimeout. The service hands both over on the Stop's context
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
	// guestSyncSkipped: no sync was sent, because the stop had no
	// address or token for the guest's agent (a rollback stop after a
	// failed start).
	guestSyncSkipped guestSync = "skipped"
)

// rootOverlaySynced is in the answer of an agent that synced its disks
// before it refused freeze_fs on an overlay root (cmd/toolboxd
// errRootOverlaySynced).
const rootOverlaySynced = "the guest synced its disks"

// guestSyncCommand is the whole command the exec runs: a constant, never
// built from anything a request or a guest supplies. Command, not Argv,
// because the agents this is for predate Argv.
const guestSyncCommand = "sync"

// guestExecPath is the agent's exec route (cmd/toolboxd handleExec).
const guestExecPath = "/process/execute"

// guestSyncExecTimeout bounds the exec, as guestSyncTimeout bounds a
// freeze. A var so tests need not wait a minute.
var guestSyncExecTimeout = guestSyncTimeout

// guestExecClient sends the exec on the toolbox transport, which keeps no
// connection between calls. The context bounds the call.
var guestExecClient = &http.Client{Transport: toolboxhttp.Transport}

// syncUnfrozenGuest has a guest that could not freeze sync its disks, and
// reports how that went; see guest_sync.go. guestIP is the address of the
// VM's own TAP: the token goes nowhere else.
func (d *Driver) syncUnfrozenGuest(ctx context.Context, sandboxID, guestIP string, flush guestFlush, agentSynced bool) guestSync {
	switch flush {
	case guestFlushRootOverlay, guestFlushUnsupported:
	default:
		return ""
	}
	if agentSynced {
		return guestSyncDone
	}
	agent := runtime.GuestAgentFrom(ctx)
	if strings.TrimSpace(agent.Address) == "" || agent.Token == "" {
		d.logger.Info("firecracker stop: no agent address or token for this stop; the guest's disks were not synced before the pause",
			"sandbox_id", sandboxID, "guest_flush", flush)
		return guestSyncSkipped
	}
	if strings.TrimSpace(agent.Address) != guestIP {
		// The row names another address than the VM's TAP: send the
		// token to no one rather than to whoever has that address.
		d.logger.Warn("firecracker stop: the sandbox's recorded address is not its VM's; the guest's disks were not synced before the pause",
			"sandbox_id", sandboxID, "recorded", agent.Address, "vm", guestIP)
		return guestSyncSkipped
	}
	start := time.Now()
	if err := execGuestSync(ctx, d.guestToolboxAddr(guestIP), agent.Token); err != nil {
		d.logger.Warn("firecracker stop: the guest's disks could not be synced before the pause; the stop goes on",
			"sandbox_id", sandboxID, "guest_flush", flush, "error", err)
		return guestSyncFailed
	}
	d.logger.Info("firecracker stop: synced the guest's disks before the pause",
		"sandbox_id", sandboxID, "guest_flush", flush, "took", time.Since(start))
	return guestSyncDone
}

// execGuestSync runs guestSyncCommand through the agent at addr. Only a
// finished run that exited 0 counts.
func execGuestSync(ctx context.Context, addr, token string) error {
	ctx, cancel := context.WithTimeout(ctx, guestSyncExecTimeout)
	defer cancel()
	// The agent kills the command at the same bound, so nothing is left
	// running in the guest when this gives up.
	body, _ := json.Marshal(models.ExecRequest{
		Command:        guestSyncCommand,
		TimeoutSeconds: int((guestSyncExecTimeout + time.Second - 1) / time.Second),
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
		return fmt.Errorf("exec sync: the agent answered %d: %s", resp.StatusCode, firstLine(raw))
	}
	var result models.ExecResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return fmt.Errorf("exec sync: decode the answer: %w", err)
	}
	switch {
	case result.TimedOut:
		return fmt.Errorf("exec sync: timed out in the guest")
	case result.ExitCode != 0:
		return fmt.Errorf("exec sync: exit %d: %s", result.ExitCode, firstLine([]byte(result.Stderr)))
	}
	return nil
}

// firstLine is the start of a guest's answer, short enough for a log line.
func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	const limit = 200
	if len(s) > limit {
		s = s[:limit]
	}
	return s
}
