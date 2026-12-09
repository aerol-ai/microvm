package rootd

import (
	"context"
	"errors"
	"log/slog"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
)

// A Firecracker VM's stop counts as done once its processes are gone: a jail
// or group the helper then cannot remove is logged and left for a later stop
// or a sweep. sandboxd keeps the VM's TAP slot, its address shut, until a
// stop answers, so failing the stop for a folder kept a VM that no longer
// runs held. Only once they are gone: a kill that fails, or processes that
// cannot be read, still fail the stop, and the VM still runs. A stop of any
// other kind still fails on a leftover too, and its caller tries again.
func TestStopHostLeavesLeftoversAfterTheKill(t *testing.T) {
	boom := errors.New("busy (fake)")
	const fc, fcpb = rootpolicy.HostFirecracker, rootdpb.HostKind_HOST_KIND_FIRECRACKER
	for _, tc := range []struct {
		name string
		kind rootpolicy.HostKind
		pb   rootdpb.HostKind
		id   string
		fail string
		// stuck: the stop fails; runs: and the host still runs.
		stuck, runs bool
		what        string
	}{
		{name: "firecracker: its jail stays", kind: fc, pb: fcpb, id: "sb-1", fail: "teardown", what: "jail"},
		{name: "firecracker: its group stays", kind: fc, pb: fcpb, id: "sb-1", fail: "RemoveGroup", what: "group"},
		{name: "firecracker: its groups cannot be read", kind: fc, pb: fcpb, id: "sb-1", fail: "Groups", what: "group"},
		{name: "firecracker: the kill fails", kind: fc, pb: fcpb, id: "sb-1", fail: "Kill", stuck: true, runs: true},
		{name: "firecracker: its processes cannot be read", kind: fc, pb: fcpb, id: "sb-1", fail: "Procs", stuck: true, runs: true},
		{name: "workerd: its jail stays", kind: rootpolicy.HostWorkerd, pb: workerd, id: "g", fail: "teardown", stuck: true},
		{name: "workerd: its group stays", kind: rootpolicy.HostWorkerd, pb: workerd, id: "g", fail: "RemoveGroup", stuck: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kernel, l := newFakeHostKernel(), newFakeLauncher()
			var logs strings.Builder
			h := &hostCalls{kernel: kernel, locks: &keyedLocks{}, log: slog.New(slog.NewTextHandler(&logs, nil)),
				launcher: map[rootpolicy.HostKind]hostLauncher{tc.kind: l}}
			group := rootpolicy.HostGroup(tc.kind, tc.id)
			if err := kernel.EnsureGroup(group); err != nil {
				t.Fatal(err)
			}
			if err := kernel.Start(exec.Command("/bin/sleep", "60"), group); err != nil {
				t.Fatal(err)
			}
			kernel.mu.Lock()
			pid := kernel.groups[group][0]
			kernel.mu.Unlock()
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			if tc.fail == "teardown" {
				l.fail["teardown"] = boom
			} else {
				kernel.fail[tc.fail] = boom
			}

			resp, err := h.stopHost(context.Background(), &rootdpb.StopHostRequest{Kind: tc.pb, Id: tc.id})
			// Signal 0 checks the process without touching it; a killed one
			// may still be a zombie until reaped, so the kill's own record
			// (the group emptied) says it went.
			kernel.mu.Lock()
			left := len(kernel.groups[group])
			kernel.mu.Unlock()
			alive := syscall.Kill(pid, 0) == nil
			if tc.runs != (left > 0 && alive) {
				t.Fatalf("host runs: %v (group holds %d, process alive %v), want %v", left > 0 && alive, left, alive, tc.runs)
			}
			if tc.stuck {
				if !errors.Is(err, boom) {
					t.Fatalf("a %s stop (%s fails): %v, want it to fail", tc.kind, tc.fail, err)
				}
				return
			}
			if err != nil || !resp.GetHad() {
				t.Fatalf("a Firecracker stop whose VM is gone: %+v, %v; want done", resp, err)
			}
			want := "root helper: host stopped, but its " + tc.what + " was not removed; left for a later stop or a sweep"
			if !strings.Contains(logs.String(), want) || !strings.Contains(logs.String(), "id="+tc.id) {
				t.Fatalf("logs %q: want %q naming the VM", logs.String(), want)
			}
		})
	}
}
