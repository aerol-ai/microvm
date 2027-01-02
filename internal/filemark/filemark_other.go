//go:build !linux && !darwin

package filemark

import "os"

// change has nothing beyond the modification time and size where the
// platform's stat is not known here.
func change(os.FileInfo) string { return "" }
