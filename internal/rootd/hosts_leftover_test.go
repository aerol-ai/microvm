package rootd

import (
	"context"
	"errors"
	"log/slog"
	"os/exec"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
)

// A Firecracker VM's stop counts as done once its processes are gone: a jail
// or group the helper then cannot remove is logged and left for a later stop
// or a sweep. sandboxd keeps the VM's TAP slot, its address shut, until a
// stop answers, so failing the stop for a folder kept a VM that no longer
// runs held. A stop of any other kind still fails, and its caller tries
// again.
func TestStopHostLeavesLeftoversAfterTheKill(t *testing.T) {
	boom := errors.New("busy (fake)")
	for _, tc := range []struct {
		name  string
		kind  rootpolicy.HostKind
		pb    rootdpb.HostKind
		id    string
		fail  string
		stuck bool // the stop fails
		what  string
	}{
		{name: "firecracker: its jail stays", kind: rootpolicy.HostFirecracker, pb: rootdpb.HostKind_HOST_KIND_FIRECRACKER, id: "sb-1", fail: "teardown", what: "jail"},
		{name: "firecracker: its group stays", kind: rootpolicy.HostFirecracker, pb: rootdpb.HostKind_HOST_KIND_FIRECRACKER, id: "sb-1", fail: "RemoveGroup", what: "group"},
		{name: "firecracker: its groups cannot be read", kind: rootpolicy.HostFirecracker, pb: rootdpb.HostKind_HOST_KIND_FIRECRACKER, id: "sb-1", fail: "Groups", what: "group"},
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
			t.Cleanup(func() { _ = kernel.Kill(context.Background(), group) })
			if tc.fail == "teardown" {
				l.fail["teardown"] = boom
			} else {
				kernel.fail[tc.fail] = boom
			}

			resp, err := h.stopHost(context.Background(), &rootdpb.StopHostRequest{Kind: tc.pb, Id: tc.id})
			if procs, _ := kernel.Procs(group); len(procs) != 0 {
				t.Fatalf("the host still runs %v", procs)
			}
			if tc.stuck {
				if !errors.Is(err, boom) {
					t.Fatalf("a %s stop with a leftover: %v, want it to fail", tc.kind, err)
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
