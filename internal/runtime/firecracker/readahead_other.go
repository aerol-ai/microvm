//go:build !linux

package firecracker

import "os"

// fadviseWillNeed does nothing off Linux, where Firecracker does not run.
func fadviseWillNeed(*os.File, int64, int64) {}
