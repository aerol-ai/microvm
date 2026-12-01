package rootclient

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
)

// fcHelper serves the Firecracker calls and records them. tapHostMAC is
// what its handshake says about EnsureTapRequest.host_mac; refuseHostMAC
// answers a request that sets it the way a helper from before the field
// does (knownFieldsOnly in internal/rootd: Unimplemented).
type fcHelper struct {
	*hostsHelper
	features      []string
	tapHostMAC    atomic.Bool
	refuseHostMAC atomic.Bool
}

func (h *fcHelper) Version(context.Context, *rootdpb.VersionRequest) (*rootdpb.VersionResponse, error) {
	return &rootdpb.VersionResponse{HelperVersion: "n", Api: rootdpb.APIVersion, Features: h.features, Hosts: h.kinds,
		TapHostMac: h.tapHostMAC.Load()}, nil
}

func (h *fcHelper) PrepareHost(_ context.Context, req *rootdpb.PrepareHostRequest) (*rootdpb.PrepareHostResponse, error) {
	h.note("prepare " + req.GetId() + " " + strings.Join(req.GetFirecracker().GetStage(), ","))
	return &rootdpb.PrepareHostResponse{RunDir: "/srv/jailer/firecracker/" + req.GetId() + "/root",
		StageDir: "/srv/jailer/firecracker/" + req.GetId() + "/stage"}, nil
}

func (h *fcHelper) EnsureTap(_ context.Context, req *rootdpb.EnsureTapRequest) (*rootdpb.EnsureTapResponse, error) {
	if req.GetHostMac() != "" && h.refuseHostMAC.Load() {
		return nil, status.Error(codes.Unimplemented, "unknown field 3 in aerolvm.rootd.v1.EnsureTapRequest")
	}
	note := "tap " + req.GetName()
	if req.GetHostMac() != "" {
		note += " mac " + req.GetHostMac()
	}
	h.note(note)
	return &rootdpb.EnsureTapResponse{Cidr: "172.16.0.0/30", HostIp: "172.16.0.1", GuestIp: "172.16.0.2", VsockCid: 3}, nil
}

func (h *fcHelper) RemoveTap(_ context.Context, req *rootdpb.RemoveTapRequest) (*rootdpb.RemoveTapResponse, error) {
	h.note("untap " + req.GetName())
	return &rootdpb.RemoveTapResponse{}, nil
}

func (h *fcHelper) MakeFilesystem(_ context.Context, req *rootdpb.MakeFilesystemRequest) (*rootdpb.MakeFilesystemResponse, error) {
	h.note("mkfs " + req.GetId() + " " + req.GetName() + " " + req.GetSource())
	return &rootdpb.MakeFilesystemResponse{}, nil
}

func TestFirecrackerCalls(t *testing.T) {
	h := &fcHelper{hostsHelper: newHostsHelper("firecracker"), features: rootdpb.Features()}
	sock := newOwnedSocket(t)
	sock.serve(t, h)
	c := New(Config{Socket: sock.path, HelperUID: uint32(os.Getuid())})
	t.Cleanup(func() { _ = c.Close() })
	ctx := ctxT(t)
	root, stage, err := c.PrepareFirecracker(ctx, "sb-1", "rootfs.ext4")
	if err != nil || root != "/srv/jailer/firecracker/sb-1/root" || stage != "/srv/jailer/firecracker/sb-1/stage" {
		t.Fatalf("PrepareFirecracker = %q %q %v", root, stage, err)
	}
	slot, err := c.EnsureTap(ctx, "fctap0")
	if err != nil || slot.GetGuestIp() != "172.16.0.2" {
		t.Fatalf("EnsureTap = %v %v", slot, err)
	}
	if err := c.RemoveTap(ctx, "fctap0"); err != nil {
		t.Fatal(err)
	}
	if err := c.MakeFilesystem(ctx, "sb-1", "rootfs.ext4", "/b", 64); err != nil {
		t.Fatal(err)
	}
	if got := h.seen(); !slices.Equal(got, []string{"prepare sb-1 rootfs.ext4", "tap fctap0", "untap fctap0", "mkfs sb-1 rootfs.ext4 /b"}) {
		t.Fatalf("calls %v", got)
	}
}

// TestFirecrackerCallsTheHelperLacks: a helper whose handshake names no
// Firecracker gets no Firecracker call.
func TestFirecrackerCallsTheHelperLacks(t *testing.T) {
	h := &fcHelper{hostsHelper: newHostsHelper("workerd"), features: []string{rootdpb.FeaturePrepareHost}}
	sock := newOwnedSocket(t)
	sock.serve(t, h)
	c := New(Config{Socket: sock.path, HelperUID: uint32(os.Getuid())})
	t.Cleanup(func() { _ = c.Close() })
	ctx := ctxT(t)
	if _, _, err := c.PrepareFirecracker(ctx, "sb-1"); err == nil {
		t.Fatal("PrepareFirecracker on a helper with no Firecracker")
	}
	if _, err := c.EnsureTap(ctx, "fctap0"); err == nil {
		t.Fatal("EnsureTap")
	}
	if err := c.RemoveTap(ctx, "fctap0"); err == nil {
		t.Fatal("RemoveTap")
	}
	if err := c.MakeFilesystem(ctx, "sb-1", "overlay.ext4", "", 0); err == nil {
		t.Fatal("MakeFilesystem")
	}
	if len(h.seen()) != 0 {
		t.Fatalf("calls sent: %v", h.seen())
	}
}

func (h *fcHelper) ShareFirecrackerFiles(_ context.Context, req *rootdpb.FirecrackerFilesRequest) (*rootdpb.FirecrackerFilesResponse, error) {
	h.note("share " + req.GetId() + " " + strings.Join(req.GetNames(), ","))
	return &rootdpb.FirecrackerFilesResponse{}, nil
}

func (h *fcHelper) HandOutFirecrackerFiles(_ context.Context, req *rootdpb.FirecrackerFilesRequest) (*rootdpb.FirecrackerFilesResponse, error) {
	h.note("hand-out " + req.GetId() + " " + strings.Join(req.GetNames(), ","))
	return &rootdpb.FirecrackerFilesResponse{}, nil
}

// TestFirecrackerSnapshotFileCalls (M1 PR 14b): the snapshot files' calls
// and a snapshot's TAP reach the helper as sent; an older helper, whose
// handshake lists no snapshot call, is sent none of them, a snapshot's TAP
// included.
func TestFirecrackerSnapshotFileCalls(t *testing.T) {
	h := &fcHelper{hostsHelper: newHostsHelper("firecracker"), features: rootdpb.Features()}
	h.tapHostMAC.Store(true)
	sock := newOwnedSocket(t)
	sock.serve(t, h)
	c := New(Config{Socket: sock.path, HelperUID: uint32(os.Getuid())})
	t.Cleanup(func() { _ = c.Close() })
	ctx := ctxT(t)
	if err := c.ShareFirecrackerFiles(ctx, "sb-1", "snapshot.memory", "snapshot.state"); err != nil {
		t.Fatal(err)
	}
	if err := c.HandOutFirecrackerFiles(ctx, "sb-1", "rootfs.ext4"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.EnsureSnapshotTap(ctx, "fctap0", 9, ""); err != nil {
		t.Fatal(err)
	}
	// A stopped VM's start sends its TAP's MAC from the stop.
	if _, err := c.EnsureSnapshotTap(ctx, "fctap0", 9, "06:f5:84:57:de:5d"); err != nil {
		t.Fatal(err)
	}
	if got := h.seen(); !slices.Equal(got, []string{"share sb-1 snapshot.memory,snapshot.state", "hand-out sb-1 rootfs.ext4", "tap fctap0", "tap fctap0 mac 06:f5:84:57:de:5d"}) {
		t.Fatalf("calls %v", got)
	}

	old := slices.DeleteFunc(rootdpb.Features(), func(f string) bool {
		return f == rootdpb.FeatureShareFirecrackerFiles || f == rootdpb.FeatureHandOutFirecrackerFiles
	})
	h2 := &fcHelper{hostsHelper: newHostsHelper("firecracker"), features: old}
	sock2 := newOwnedSocket(t)
	sock2.serve(t, h2)
	c2 := New(Config{Socket: sock2.path, HelperUID: uint32(os.Getuid())})
	t.Cleanup(func() { _ = c2.Close() })
	for _, call := range []func() error{
		func() error { return c2.ShareFirecrackerFiles(ctx, "sb-1", "snapshot.memory") },
		func() error { return c2.HandOutFirecrackerFiles(ctx, "sb-1", "snapshot.memory") },
		func() error { _, err := c2.EnsureSnapshotTap(ctx, "fctap0", 9, ""); return err },
	} {
		if err := call(); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("a call an older helper lacks = %v", err)
		}
	}
	if got := h2.seen(); len(got) != 0 {
		t.Fatalf("an older helper was sent %v", got)
	}
}

// Agent N with helper N-1 (review of #1540): a helper from before
// EnsureTapRequest.host_mac refuses any request that sets it. A stopped
// VM's start must still work there, with the kernel's MAC as before the
// field, not fail until the helper is swapped too.
func TestSnapshotTapWithAHelperOlderThanHostMAC(t *testing.T) {
	ctx := ctxT(t)
	const mac = "06:f5:84:57:de:5d"
	start := func(t *testing.T, h *fcHelper) *Client {
		t.Helper()
		sock := newOwnedSocket(t)
		sock.serve(t, h)
		c := New(Config{Socket: sock.path, HelperUID: uint32(os.Getuid())})
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	older := func() *fcHelper {
		h := &fcHelper{hostsHelper: newHostsHelper("firecracker"), features: rootdpb.Features()}
		h.refuseHostMAC.Store(true)
		return h
	}

	t.Run("the handshake says it is older", func(t *testing.T) {
		h := older()
		c := start(t, h)
		if _, err := c.EnsureSnapshotTap(ctx, "fctap0", 9, mac); err != nil {
			t.Fatalf("a stopped VM's TAP with an older helper: %v", err)
		}
		if got := h.seen(); !slices.Equal(got, []string{"tap fctap0"}) {
			t.Fatalf("calls %v, want the request without host_mac", got)
		}
	})

	t.Run("a supervisor went back to an older helper", func(t *testing.T) {
		h := &fcHelper{hostsHelper: newHostsHelper("firecracker"), features: rootdpb.Features()}
		h.tapHostMAC.Store(true)
		c := start(t, h)
		if _, err := c.EnsureSnapshotTap(ctx, "fctap0", 9, mac); err != nil {
			t.Fatal(err)
		}
		// The swap back: the same socket now answers as the older copy.
		h.tapHostMAC.Store(false)
		h.refuseHostMAC.Store(true)
		if _, err := c.EnsureSnapshotTap(ctx, "fctap1", 9, mac); err != nil {
			t.Fatalf("a start after the swap back: %v", err)
		}
		if got := h.seen(); !slices.Equal(got, []string{"tap fctap0 mac " + mac, "tap fctap1"}) {
			t.Fatalf("calls %v, want the MAC, then the request without it", got)
		}
		// The next start goes straight to the old request.
		if _, err := c.EnsureSnapshotTap(ctx, "fctap2", 9, mac); err != nil {
			t.Fatal(err)
		}
		if got := h.seen(); got[len(got)-1] != "tap fctap2" {
			t.Fatalf("calls %v", got)
		}
	})

	t.Run("a helper that says it reads the field and refuses it", func(t *testing.T) {
		h := &fcHelper{hostsHelper: newHostsHelper("firecracker"), features: rootdpb.Features()}
		h.tapHostMAC.Store(true)
		h.refuseHostMAC.Store(true)
		c := start(t, h)
		if _, err := c.EnsureSnapshotTap(ctx, "fctap0", 9, mac); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("= %v, want the refusal, not a silent drop of the MAC", err)
		}
		if got := h.seen(); len(got) != 0 {
			t.Fatalf("calls %v", got)
		}
	})
}
