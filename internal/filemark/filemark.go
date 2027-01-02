// Package filemark is the change key of a file a running process reads
// again when it changes (#2797): sandboxd's ca.crt, node.crt and node.key
// (internal/cluster), toolboxd's worker CA (internal/podtrust). One key for
// both.
//
// The key is the file's modification time, size, device, inode and change
// time. Never its access time: reading a file is not a change, and a key
// with it would read the file again after every read (on Linux the whole
// stat, fi.Sys(), holds it). The inode catches a new file at the path (the
// kubelet's swap through a new ..data directory, an atomic rename) even
// when a copy kept its modification time and size; the change time, which
// no one can set, catches a write that put the old modification time back.
package filemark

import (
	"fmt"
	"os"
)

// Of is fi's change key.
func Of(fi os.FileInfo) string {
	return fmt.Sprintf("%d:%d:%s", fi.ModTime().UnixNano(), fi.Size(), change(fi))
}
