package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/toolboxwire"
)

// TestMain starts every test from a read-only guest root. Tests run on
// hosts and in containers whose own root may be an overlayfs, and the
// root_overlay op and freeze_fs answer for the guest's root; a test that
// needs the writable overlay stands it in (withOverlayRoot).
func TestMain(m *testing.M) {
	rootIsOverlayFn = func() (bool, error) { return false, nil }
	os.Exit(m.Run())
}

func withOverlayRoot(t *testing.T, over bool, err error) {
	t.Helper()
	orig := rootIsOverlayFn
	rootIsOverlayFn = func() (bool, error) { return over, err }
	t.Cleanup(func() { rootIsOverlayFn = orig })
}

// fakeRootOverlayOps records each step and fails the one named in failAt.
type fakeRootOverlayOps struct {
	isOverlay    bool
	isOverlayErr error
	failAt       string
	err          error
	calls        []string
}

func (f *fakeRootOverlayOps) step(call string) error {
	f.calls = append(f.calls, call)
	if f.failAt != "" && strings.HasPrefix(call, f.failAt) {
		if f.err != nil {
			return f.err
		}
		return errors.New("fail " + call)
	}
	return nil
}

func (f *fakeRootOverlayOps) rootIsOverlay() (bool, error) { return f.isOverlay, f.isOverlayErr }
func (f *fakeRootOverlayOps) makeRootPrivate() error       { return f.step("private /") }
func (f *fakeRootOverlayOps) mkdirAll(dir string, perm os.FileMode) error {
	return f.step("mkdir " + dir + " " + perm.String())
}
func (f *fakeRootOverlayOps) mountDisk(device, dir string) error {
	return f.step("mount ext4 " + device + " " + dir)
}
func (f *fakeRootOverlayOps) mountOverlay(lower, upper, work, dir string) error {
	return f.step("mount overlay " + lower + " " + upper + " " + work + " " + dir)
}
func (f *fakeRootOverlayOps) unmount(dir string) error   { return f.step("umount " + dir) }
func (f *fakeRootOverlayOps) pivotInto(dir string) error { return f.step("pivot " + dir) }

const (
	tmpDisk   = "/tmp/.aerolvm-root"
	tmpUpper  = tmpDisk + "/upper"
	tmpWork   = tmpDisk + "/work"
	tmpMerged = tmpDisk + "/root"
)

// TestSetupRootOverlayMovesTheRootOntoTheOverlay: the disk is mounted on
// the tmpfs, its upper and work folders made, the overlay of / mounted, and
// only then is the root moved, in that order. Nothing is unmounted.
func TestSetupRootOverlayMovesTheRootOntoTheOverlay(t *testing.T) {
	ops := &fakeRootOverlayOps{}
	if err := setupRootOverlay(ops, "/dev/vdb"); err != nil {
		t.Fatalf("setupRootOverlay: %v", err)
	}
	want := []string{
		"private /",
		"mkdir " + tmpDisk + " -rwx------",
		"mount ext4 /dev/vdb " + tmpDisk,
		"mkdir " + tmpUpper + " -rwxr-xr-x",
		"mkdir " + tmpWork + " -rwxr-xr-x",
		"mkdir " + tmpMerged + " -rwxr-xr-x",
		"mount overlay / " + tmpUpper + " " + tmpWork + " " + tmpMerged,
		"pivot " + tmpMerged,
	}
	if !reflect.DeepEqual(ops.calls, want) {
		t.Fatalf("steps:\n got %q\nwant %q", ops.calls, want)
	}
}

// TestSetupRootOverlayLeavesAnOverlayRoot: a root that is already the
// overlay is not moved again.
func TestSetupRootOverlayLeavesAnOverlayRoot(t *testing.T) {
	ops := &fakeRootOverlayOps{isOverlay: true}
	if err := setupRootOverlay(ops, "/dev/vdb"); err != nil || len(ops.calls) != 0 {
		t.Fatalf("setupRootOverlay on an overlay root = %v, steps %q; want nothing done", err, ops.calls)
	}
	// A root that cannot be looked at is set up as usual.
	ops = &fakeRootOverlayOps{isOverlayErr: errors.New("statfs")}
	if err := setupRootOverlay(ops, "/dev/vdb"); err != nil || len(ops.calls) == 0 {
		t.Fatalf("setupRootOverlay when statfs fails = %v, steps %q", err, ops.calls)
	}
}

func TestSetupRootOverlayRefusesAnythingButAVirtioDisk(t *testing.T) {
	for _, dev := range []string{"", "vdb", "/dev/sda", "/dev/vdb1", "/dev/vd", "/dev/../dev/vdb", "/dev/vdb\n"} {
		ops := &fakeRootOverlayOps{}
		if err := setupRootOverlay(ops, dev); err == nil || len(ops.calls) != 0 {
			t.Errorf("setupRootOverlay(%q) = %v, steps %q; want refused before any step", dev, err, ops.calls)
		}
	}
}

// TestSetupRootOverlayUnwindsAFailedStep: whatever fails before the move,
// the root stays where it was and what was mounted for it is unmounted, so
// toolboxd-init carries on with the read-only root.
func TestSetupRootOverlayUnwindsAFailedStep(t *testing.T) {
	for _, tc := range []struct {
		failAt    string
		wantError string
		wantTail  []string // the steps after the failed one
	}{
		{"private", "make / private", nil},
		{"mkdir " + tmpDisk + " ", "is /tmp a tmpfs?", nil},
		{"mount ext4", "mount /dev/vdb", nil},
		{"mkdir " + tmpWork, "make " + tmpWork, []string{"umount " + tmpDisk}},
		{"mount overlay", "does the kernel have overlayfs?", []string{"umount " + tmpDisk}},
		{"pivot", "move the root", []string{"umount " + tmpMerged, "umount " + tmpDisk}},
	} {
		t.Run(tc.failAt, func(t *testing.T) {
			ops := &fakeRootOverlayOps{failAt: tc.failAt}
			err := setupRootOverlay(ops, "/dev/vdb")
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("err = %v, want one saying %q", err, tc.wantError)
			}
			failed := -1
			for i, c := range ops.calls {
				if strings.HasPrefix(c, tc.failAt) {
					failed = i
					break
				}
			}
			if failed < 0 {
				t.Fatalf("step %q never ran: %q", tc.failAt, ops.calls)
			}
			if tail := ops.calls[failed+1:]; !reflect.DeepEqual(tail, tc.wantTail) && (len(tail) != 0 || tc.wantTail != nil) {
				t.Fatalf("after the failed step: %q, want %q", tail, tc.wantTail)
			}
		})
	}
}

// An unmount that fails while unwinding is reported with the first error.
func TestSetupRootOverlayReportsAFailedUnwind(t *testing.T) {
	ops := &unwindFails{fakeRootOverlayOps: fakeRootOverlayOps{failAt: "mount overlay"}}
	err := setupRootOverlay(ops, "/dev/vdb")
	if err == nil || !strings.Contains(err.Error(), "overlayfs") || !strings.Contains(err.Error(), "unmount "+tmpDisk) {
		t.Fatalf("err = %v, want the overlay failure and the unmount failure", err)
	}
}

type unwindFails struct{ fakeRootOverlayOps }

func (u *unwindFails) unmount(string) error { return errors.New("busy") }

// After pivot_root itself worked, the mounts are the root's: nothing is
// unmounted, and the error still says the move did not finish.
func TestSetupRootOverlayKeepsTheMountsAfterPivot(t *testing.T) {
	ops := &fakeRootOverlayOps{failAt: "pivot", err: errAfterPivot}
	err := setupRootOverlay(ops, "/dev/vdb")
	if !errors.Is(err, errAfterPivot) {
		t.Fatalf("err = %v, want errAfterPivot", err)
	}
	if last := ops.calls[len(ops.calls)-1]; last != "pivot "+tmpMerged {
		t.Fatalf("steps after pivot: %q; want none", ops.calls)
	}
}

func TestRunRootOverlayWantsOneDevice(t *testing.T) {
	for _, args := range [][]string{nil, {"/dev/vdb", "/dev/vdc"}} {
		if err := runRootOverlay(args); err == nil || !strings.Contains(err.Error(), "want one device") {
			t.Errorf("runRootOverlay(%q) = %v", args, err)
		}
	}
	// A test never makes the real system calls: on a Linux runner as root
	// they would change the machine's own root mount.
	origOps := rootOverlayOpsFn
	t.Cleanup(func() { rootOverlayOpsFn = origOps })
	ops := &fakeRootOverlayOps{}
	rootOverlayOpsFn = func() rootOverlayOps { return ops }
	if err := runRootOverlay([]string{"/dev/vdz"}); err != nil || len(ops.calls) == 0 {
		t.Fatalf("one device: %v, steps %q", err, ops.calls)
	}
}

// A move that worked but could not let the old root go still leaves / on
// the overlay: toolboxd-init must mount /proc and the rest again, so the
// mode succeeds and says what happened. Any other failure fails it.
func TestRunRootOverlayAfterPivot(t *testing.T) {
	origOps, origErr := rootOverlayOpsFn, rootOverlayStderr
	t.Cleanup(func() { rootOverlayOpsFn, rootOverlayStderr = origOps, origErr })
	var warned strings.Builder
	rootOverlayStderr = &warned
	rootOverlayOpsFn = func() rootOverlayOps { return &fakeRootOverlayOps{failAt: "pivot", err: errAfterPivot} }
	if err := runRootOverlay([]string{"/dev/vdb"}); err != nil {
		t.Fatalf("runRootOverlay after a pivot = %v, want nil", err)
	}
	if !strings.Contains(warned.String(), "the root is the overlay now") {
		t.Fatalf("warning %q", warned.String())
	}
	rootOverlayOpsFn = func() rootOverlayOps { return &fakeRootOverlayOps{failAt: "mount overlay"} }
	if err := runRootOverlay([]string{"/dev/vdb"}); err == nil {
		t.Fatal("a failed move reported success")
	}
	rootOverlayOpsFn = func() rootOverlayOps { return &fakeRootOverlayOps{} }
	if err := runRootOverlay([]string{"/dev/vdb"}); err != nil {
		t.Fatalf("a clean move: %v", err)
	}
}

// TestMainRootOverlaySubprocess runs `toolboxd --root-overlay` the way
// toolboxd-init does: it exits 1 with the reason when the move fails, so
// the init keeps the read-only root, and never starts the agent.
func TestMainRootOverlaySubprocess(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcessMainRootOverlay")
	cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS_ROOT_OVERLAY=1")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "toolboxd: --root-overlay") {
		t.Fatalf("--root-overlay with a bad device: %v: %s; want exit 1 with the reason", err, out)
	}
}

func TestHelperProcessMainRootOverlay(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_ROOT_OVERLAY") == "" {
		return
	}
	os.Args = []string{"toolboxd", rootOverlayFlag, "/dev/sda"}
	main()
	os.Exit(0)
}

// TestVsock_RootOverlayAnswersForTheGuestRoot: the host asks a template
// VM whether its root is the writable overlay before saving the snapshot.
func TestVsock_RootOverlayAnswersForTheGuestRoot(t *testing.T) {
	h, _, _ := freezeHandler()
	if resp := opRoundTrip(t, h, VsockMessage{Op: OpRootOverlay}); resp.Ok || !strings.Contains(resp.Error, "not a writable overlay") {
		t.Fatalf("root_overlay on a read-only root = %+v, want an error", resp)
	}
	withOverlayRoot(t, true, nil)
	if resp := opRoundTrip(t, h, VsockMessage{Op: OpRootOverlay}); !resp.Ok {
		t.Fatalf("root_overlay on the overlay root = %+v, want Ok", resp)
	}
	withOverlayRoot(t, false, errors.New("statfs /: broken"))
	if resp := opRoundTrip(t, h, VsockMessage{Op: OpRootOverlay}); resp.Ok || !strings.Contains(resp.Error, "statfs") {
		t.Fatalf("root_overlay when statfs fails = %+v, want its error", resp)
	}
}

// A handler without the capability answers "unknown op", as an agent from
// before it does; the host reads that as a read-only root.
func TestVsock_RootOverlayUnknownWithoutTheCapability(t *testing.T) {
	err := dispatchVsock(context.Background(), VsockMessage{Op: OpRootOverlay}, pingOnlyHandler{})
	if err == nil || !strings.Contains(err.Error(), "unknown op") {
		t.Fatalf("dispatch root_overlay to a plain handler = %v, want unknown op", err)
	}
}

type pingOnlyHandler struct{}

func (pingOnlyHandler) OnPing(context.Context) error                         { return nil }
func (pingOnlyHandler) OnPreSnapshot(context.Context, json.RawMessage) error { return nil }
func (pingOnlyHandler) OnPostResume(context.Context, json.RawMessage) error  { return nil }

// TestVsock_FreezeRefusesAnOverlayRoot: an overlayfs cannot be frozen, and
// a snapshot of the root disk would hold none of the sandbox's changes. The
// refusal says so, nothing is frozen, and no safety thaw is set. The agent
// syncs before it refuses, so a VM booted fresh from its kept disks finds
// its last writes there, and the answer says it synced, so the host does
// not sync again. A failed sync is not claimed: the answer is the plain
// refusal, and the host runs sync itself.
func TestVsock_FreezeRefusesAnOverlayRoot(t *testing.T) {
	for _, tc := range []struct {
		name       string
		syncErr    error
		want       error
		wantSynced bool
	}{
		{"synced, and says so", nil, errRootOverlaySynced, true},
		{"the sync fails", errors.New("EIO"), errRootOverlayFreeze, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, q, timers := freezeHandler()
			q.syncErr = tc.syncErr
			withOverlayRoot(t, true, nil)
			resp := opRoundTrip(t, h, VsockMessage{Op: OpFreezeFS, Data: freezeData(60_000)})
			if resp.Ok || resp.Error != tc.want.Error() {
				t.Fatalf("freeze_fs on the overlay root = %+v, want %q", resp, tc.want)
			}
			// The host reads the answer by the shared phrases: the
			// refusal in both, the sync only when it ran.
			if !strings.Contains(resp.Error, toolboxwire.RootOverlayRefusal) {
				t.Fatalf("answer %q lost the refusal the host reads", resp.Error)
			}
			if got := strings.Contains(resp.Error, toolboxwire.RootOverlaySynced); got != tc.wantSynced {
				t.Fatalf("answer %q says synced = %v, want %v", resp.Error, got, tc.wantSynced)
			}
			if q.syncCalls != 1 {
				t.Fatalf("syncs before the refusal = %d, want 1", q.syncCalls)
			}
			if len(q.recorded()) != 0 || len(timers.timers) != 0 || h.freeze.frozen {
				t.Fatalf("refused freeze still froze: calls %v, timers %d, frozen %v",
					q.recorded(), len(timers.timers), h.freeze.frozen)
			}
		})
	}
}
