package rootclient

import (
	"context"
	"errors"

	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
)

// The Firecracker calls (M1 PR 9b): in privilege mode split the helper
// runs a VM through the jailer (a host of kind FIRECRACKER, hosts.go),
// makes its TAP and its filesystems.

// PrepareFirecracker has the helper make a VM's jail and move the disks
// sandboxd built in its stage folder (stage: "rootfs.ext4",
// "overlay.ext4") into the chroot. It answers the chroot and the stage
// folder.
func (c *Client) PrepareFirecracker(ctx context.Context, id string, stage ...string) (root, stageDir string, err error) {
	kind := rootdpb.HostKind_HOST_KIND_FIRECRACKER
	if err := c.requireHost(ctx, rootdpb.FeaturePrepareHost, kind); err != nil {
		return "", "", err
	}
	req := &rootdpb.PrepareHostRequest{Kind: kind, Id: id, Firecracker: &rootdpb.FirecrackerHostSpec{Stage: stage}}
	resp, err := call(ctx, c, rootdpb.FeaturePrepareHost, req, rootdpb.RootHelperClient.PrepareHost)
	return resp.GetRunDir(), resp.GetStageDir(), err
}

// EnsureTap has the helper make sure one of the TAP pool's devices is up,
// and answers the slot it worked out from the name.
func (c *Client) EnsureTap(ctx context.Context, name string) (*rootdpb.EnsureTapResponse, error) {
	if err := c.Require(ctx, rootdpb.FeatureEnsureTap); err != nil {
		return nil, err
	}
	return call(ctx, c, rootdpb.FeatureEnsureTap, &rootdpb.EnsureTapRequest{Name: name}, rootdpb.RootHelperClient.EnsureTap)
}

// EnsureSnapshotTap is EnsureTap for a VM restored from a snapshot (M1 PR
// 14b): the TAP's neighbor entry gets the MAC the snapshot froze, which
// the helper works out from the snapshot's guest CID. An older helper,
// whose handshake does not list the snapshot calls, would refuse the
// field: it is not sent one (UnsupportedError).
//
// hostMAC, when not empty, is the MAC the TAP's host end gets: a stopped
// VM's own, from its stop (EnsureTapRequest.host_mac). A helper older than
// that field refuses any request that sets it, so it is sent only to a
// helper whose handshake says it reads it (Info.TapHostMAC); an older one
// gets the request without it, and the TAP the kernel's MAC, as before the
// field. The start then works, with the old stall on the guest's first
// connections, instead of failing until the helper is swapped too (agent
// N with helper N-1). A helper a supervisor went back to answers the call
// Unimplemented: the handshake is asked again, and the request sent again
// without the MAC if the helper now running does not read it (EnsureTap
// is safe to repeat).
func (c *Client) EnsureSnapshotTap(ctx context.Context, name string, guestCID uint32, hostMAC string) (*rootdpb.EnsureTapResponse, error) {
	s, err := c.require(ctx, rootdpb.FeatureShareFirecrackerFiles)
	if err != nil {
		return nil, err
	}
	ensure := func(mac string) (*rootdpb.EnsureTapResponse, error) {
		return call(ctx, c, rootdpb.FeatureEnsureTap, &rootdpb.EnsureTapRequest{Name: name, GuestCid: guestCID, HostMac: mac}, rootdpb.RootHelperClient.EnsureTap)
	}
	if hostMAC == "" || !s.info.TapHostMAC {
		return ensure("")
	}
	resp, err := ensure(hostMAC)
	if err == nil || !errors.Is(err, ErrUnsupported) {
		return resp, err
	}
	if s, rerr := c.require(ctx, rootdpb.FeatureShareFirecrackerFiles); rerr != nil || s.info.TapHostMAC {
		return nil, err
	}
	return ensure("")
}

// ShareFirecrackerFiles has the helper link files sandboxd put in a VM's
// stage folder into its chroot, read-only for the jailer's user: a
// snapshot's memory and state, a template's root disk. They stay sandboxd's.
func (c *Client) ShareFirecrackerFiles(ctx context.Context, id string, names ...string) error {
	_, err := call(ctx, c, rootdpb.FeatureShareFirecrackerFiles, &rootdpb.FirecrackerFilesRequest{Id: id, Names: names},
		rootdpb.RootHelperClient.ShareFirecrackerFiles)
	return err
}

// HandOutFirecrackerFiles has the helper let sandboxd's group read files in
// a VM's chroot (a snapshot's memory and state, the VM's disks), for
// sandboxd to copy out.
func (c *Client) HandOutFirecrackerFiles(ctx context.Context, id string, names ...string) error {
	_, err := call(ctx, c, rootdpb.FeatureHandOutFirecrackerFiles, &rootdpb.FirecrackerFilesRequest{Id: id, Names: names},
		rootdpb.RootHelperClient.HandOutFirecrackerFiles)
	return err
}

// RemoveTap has the helper make sure one of the pool's TAPs is gone.
func (c *Client) RemoveTap(ctx context.Context, name string) error {
	if err := c.Require(ctx, rootdpb.FeatureRemoveTap); err != nil {
		return err
	}
	_, err := call(ctx, c, rootdpb.FeatureRemoveTap, &rootdpb.RemoveTapRequest{Name: name}, rootdpb.RootHelperClient.RemoveTap)
	return err
}

// MakeFilesystem has the helper make an ext4 filesystem in a VM's disk file
// name in its stage folder: from the folder source with sizeMiB, or, with
// no source, empty in the file sandboxd made.
func (c *Client) MakeFilesystem(ctx context.Context, id, name, source string, sizeMiB uint64) error {
	if err := c.Require(ctx, rootdpb.FeatureMakeFilesystem); err != nil {
		return err
	}
	req := &rootdpb.MakeFilesystemRequest{Id: id, Name: name, Source: source, SizeMib: sizeMiB}
	_, err := call(ctx, c, rootdpb.FeatureMakeFilesystem, req, rootdpb.RootHelperClient.MakeFilesystem)
	return err
}
