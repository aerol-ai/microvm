//go:build !unix

package oci

// injectOpenFlags is empty where these open flags do not exist. The builder
// runs on Linux hosts (inject_unix.go); this keeps the package building
// elsewhere, with the Lstat check in prepareInjectDestination as the guard.
const injectOpenFlags = 0
