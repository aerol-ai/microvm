//go:build !linux && !darwin

package cluster

import "os"

// fileChange has nothing beyond the modification time and size where the
// platform's stat is not known here.
func fileChange(os.FileInfo) string { return "" }
