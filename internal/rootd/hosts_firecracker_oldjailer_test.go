package rootd

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
)

// A VM started before SB_JAILER_UID changed runs on as the user it was
// started as: the default moved from 1000 to 61002 (#2460), and a VM
// keeps running through an upgrade. Its chroot is that user's, and so is
// what it writes there.

// oldJailerVM makes id's jail and its chroot's files, then moves
// SB_JAILER_UID to 61002 as an upgrade does. It answers the chroot's
// owner, the VM's user from before: the test's own uid (then not the
// agent's), or as root 1000, given to it for real.
func oldJailerVM(t *testing.T, f *firecrackerHosts, id string, files ...string) (root string, old int) {
	t.Helper()
	_, root = filesJail(t, f, id)
	old = os.Getuid()
	for _, n := range files {
		if err := os.WriteFile(filepath.Join(root, n), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if old == 0 {
		old = 1000
		for _, p := range append([]string{root}, prefixAll(root, files)...) {
			if err := os.Chown(p, old, -1); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.cfg.AgentUID = uint32(old) + 1
	f.cfg.UID, f.cfg.GID = 61002, 61002
	return root, old
}

func prefixAll(dir string, names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = filepath.Join(dir, n)
	}
	return out
}

// rootChowns lists the owners folders were given from call from: the
// stage folder's (the agent's) and the chroot's.
func rootChowns(cl *chownLog, from int) []string {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(cl.got[from:]), func(s string) bool { return !strings.HasPrefix(s, "dir:") })
}

// TestFirecrackerRunningVMKeepsItsJailerUser: PrepareHost on the running
// VM leaves its chroot its old user's (before: given to 61002, which
// locked the VM out of its own folder), a disk staged by an earlier call
// is the old user's and counts as staged, and the VM's own files are
// handed out (before: "belongs to uid 1000, not the jailer's user"). It
// is logged once. Its next start makes a chroot for 61002.
func TestFirecrackerRunningVMKeepsItsJailerUser(t *testing.T) {
	f, cl := newTestFirecracker(t)
	var logs bytes.Buffer
	f.logger = slog.New(slog.NewTextHandler(&logs, nil))
	root, old := oldJailerVM(t, f, "sb-old", rootpolicy.FirecrackerRootfs, rootpolicy.FirecrackerMemory, rootpolicy.FirecrackerState)
	stage := filepath.Join(filepath.Dir(root), "stage")
	agentGID := itoa(f.agentGID)

	before := len(cl.got)
	spec := &rootdpb.PrepareHostRequest{Firecracker: &rootdpb.FirecrackerHostSpec{Stage: []string{rootpolicy.FirecrackerRootfs}}}
	if _, err := f.prepare("sb-old", true, spec); err != nil {
		t.Fatalf("PrepareHost on the running VM: %v", err)
	}
	if !slices.Contains(cl.got[before:], "dir:"+itoa(old)+":"+agentGID) || slices.Contains(cl.got[before:], "dir:61002:"+agentGID) {
		t.Fatalf("the running VM's chroot was given %v; want its own user %d's kept", cl.got[before:], old)
	}
	if _, err := os.Lstat(filepath.Join(stage, rootpolicy.FirecrackerRootfs)); err == nil {
		t.Fatal("the test put a disk in the stage folder")
	}

	before = len(cl.got)
	names := []string{rootpolicy.FirecrackerMemory, rootpolicy.FirecrackerState}
	if err := f.handOut("sb-old", names); err != nil {
		t.Fatalf("hand out the running VM's snapshot: %v", err)
	}
	if got := cl.got[before:]; len(got) != len(names) || slices.ContainsFunc(got, func(s string) bool { return s != "file:-1:"+agentGID }) {
		t.Fatalf("handed out %v; want each file's group, the agent's", got)
	}
	if n := strings.Count(logs.String(), "still runs as the jailer's user it was started as"); n != 1 {
		t.Fatalf("logged %d times, want once:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "id=sb-old uid="+itoa(old)+" jailer_uid=61002") {
		t.Fatalf("the log does not name the VM and both users:\n%s", logs.String())
	}

	// The next start: a fresh chroot, for SB_JAILER_UID.
	before = len(cl.got)
	_, done, err := f.command(context.Background(), "sb-old", &rootdpb.SpawnHostRequest{})
	if err != nil {
		t.Fatal(err)
	}
	done()
	if got := rootChowns(cl, before); !slices.Contains(got, "dir:61002:"+agentGID) {
		t.Fatalf("the restarted VM's chroot was given %v; want 61002's", got)
	}
	if _, ok := f.oldJailer.Load("sb-old"); ok {
		t.Fatal("the restarted VM is still listed as running as its old user")
	}
}

// TestFirecrackerChrootUserNeverAnother: a running VM's chroot keeps an
// owner other than SB_JAILER_UID only when that is no one else's. Root,
// the agent and every other AerolVM process's uid get SB_JAILER_UID, so
// the helper never hands out their files as the VM's.
func TestFirecrackerChrootUserNeverAnother(t *testing.T) {
	others, err := otherUIDs(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	notJailers := map[uint32]string{}
	for id, who := range others {
		notJailers[id] = strings.Join(who, " and ")
	}
	delete(notJailers, defaultJailerUID)
	for _, tc := range []struct {
		name  string
		owner uint32
		want  int
	}{
		{"the jailer's own", 61002, 61002},
		{"the old default, kept", 1000, 1000},
		{"another old jailer user, kept", 990, 990},
		{"root", 0, 61002},
		{"the agent", 65531, 61002},
		{"the WASM workers' default", defaultWasmWorkerID, 61002},
		{"the V8 jail's default", defaultV8JailID, 61002},
		{"nobody", nobodyUID, 61002},
		{"the images' user", imageUID, 61002},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			f := &firecrackerHosts{cfg: &FirecrackerHostsConfig{UID: 61002, GID: 61002, AgentUID: 65531, NotJailers: notJailers},
				logger: slog.New(slog.NewTextHandler(&logs, nil))}
			if got := f.chrootUser("sb-1", tc.owner); got != tc.want {
				t.Fatalf("chrootUser(%d) = %d, want %d", tc.owner, got, tc.want)
			}
			if kept := tc.want != 61002; kept != strings.Contains(logs.String(), "still runs as") {
				t.Fatalf("kept %v, logged:\n%s", kept, logs.String())
			}
		})
	}
}

// TestFirecrackerChrootOfAnotherUserNotKept: through PrepareHost and the
// hand-out, a chroot whose owner is another process's or the agent's is
// given to SB_JAILER_UID, as before #2460, and the files it holds of that
// owner are not handed out.
func TestFirecrackerChrootOfAnotherUserNotKept(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(f *firecrackerHosts, owner int)
	}{
		{"another process's uid", func(f *firecrackerHosts, owner int) {
			f.cfg.NotJailers = map[uint32]string{uint32(owner): "SB_WASM_WORKER_UID"}
		}},
		{"the agent's uid", func(f *firecrackerHosts, owner int) { f.cfg.AgentUID = uint32(owner) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, cl := newTestFirecracker(t)
			var logs bytes.Buffer
			f.logger = slog.New(slog.NewTextHandler(&logs, nil))
			_, owner := oldJailerVM(t, f, "sb-2", rootpolicy.FirecrackerMemory)
			tc.edit(f, owner)
			before := len(cl.got)
			if _, err := f.prepare("sb-2", true, &rootdpb.PrepareHostRequest{}); err != nil {
				t.Fatal(err)
			}
			if got := rootChowns(cl, before); !slices.Contains(got, "dir:61002:"+itoa(f.agentGID)) {
				t.Fatalf("the chroot was given %v; want 61002's", got)
			}
			if err := f.handOut("sb-2", []string{rootpolicy.FirecrackerMemory}); err == nil || !strings.Contains(err.Error(), "not the jailer's user") {
				t.Fatalf("handed out a file of uid %d: %v", owner, err)
			}
			if strings.Contains(logs.String(), "still runs as") {
				t.Fatalf("logged a VM as running as uid %d:\n%s", owner, logs.String())
			}
		})
	}
}
