//go:build linux

package hostproc

// dropChecked: DropPrivileges drops here, so CheckDropSafe reads the sysctl.
const dropChecked = true
