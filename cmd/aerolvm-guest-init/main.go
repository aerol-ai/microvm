// Command aerolvm-guest-init is the first program of the measured guest:
// the /init of the initrd AerolVM builds for confidential Nitro sandboxes
// (packaging/guest-initrd; plans/security-gaps-m1-m4.md §5.2). The Nitro
// System measures the guest kernel, its command line and this initrd into
// PCR0, PCR1 and PCR2 before the guest runs, and every release publishes
// those values. So this program is part of what a release's PCRs name.
//
// It mounts /proc, /sys and /dev, dials the parent instance over vsock
// (protocol.go), and answers each ATTEST request with the attestation
// document /dev/nsm returns. A confidential sandbox boots this image, the
// same for every sandbox, so the parent hands the guest its sandbox over
// that channel (BOOT, boot.go): the init measures the image, the profile
// and the sandbox into PCR16-18 and locks them, sets up the network and
// mounts the sandbox's disk, and on the parent's DONE makes that disk the
// root and runs toolboxd-init there, as the kernel did on the command
// line's root= and init= before.
//
// It uses the standard library only. So the initrd's bytes depend on this
// folder and the Go toolchain pinned in packaging/guest-initrd/nitro.env,
// never on the module's other dependencies (a dependency bump would
// otherwise change a release's PCRs).
package main

import (
	"fmt"
	"os"
)

func main() {
	s := newSystem()
	err := run(s, -1)
	fmt.Fprintf(s.console(), "aerolvm-guest-init: %v; powering off\n", err)
	if err := s.powerOff(); err != nil {
		fmt.Fprintf(os.Stderr, "aerolvm-guest-init: power off: %v\n", err)
	}
	// PID 1 must not return: the kernel would panic. With panic=1 on the
	// command line that ends the VM too, but a clean power off is clearer.
	select {}
}
