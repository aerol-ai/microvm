//go:build !linux

package hostproc

// dropChecked: no drop here (DropPrivileges refuses), so nothing to check.
const dropChecked = false
