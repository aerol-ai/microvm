//go:build !unix

package oci

import "os"

// injectOpenFlags is empty where O_NONBLOCK does not exist. The builder
// runs on Linux hosts (inject_unix.go); this keeps the package building
// elsewhere, with the Lstat check in prepareInjectDestination as the guard.
const injectOpenFlags = 0

// injectLinks reports one name: the link count is not read here.
func injectLinks(os.FileInfo) uint64 { return 1 }
