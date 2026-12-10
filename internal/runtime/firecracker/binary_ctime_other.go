//go:build !linux && !darwin

package firecracker

import (
	"os"
	"time"
)

// changeTime has no ctime to read here: sameBinary then compares the
// rest. Firecracker runs on Linux only.
func changeTime(os.FileInfo) time.Time { return time.Time{} }
