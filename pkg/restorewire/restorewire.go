// Package restorewire is the contract between `sandboxd restore
// --bootstrap` and the operator that runs it in a restore pod: the refusal
// codes, and the last line the command prints when it refuses. The
// operator reads that line from the pod's termination message and shows
// the code on the AerolCluster, so a code here is never renamed, and a new
// one needs the operator's text for it (operator restoreRefusals) and a
// runbook row (internal/nodeops TestRunbookListsEveryRefusal).
package restorewire

import (
	"fmt"
	"regexp"
	"strings"
)

// ExitRefused is the command's exit status when it refused its input.
// Nothing was written then.
const ExitRefused = 3

// The refusal codes.
const (
	// Checksum: the file's SHA-256 is not --sha256.
	Checksum = "ChecksumMismatch"
	// TargetNotEmpty: the disk holds a node already.
	TargetNotEmpty = "TargetNotEmpty"
	// BadArchive: the file is not a usable backup of a server.
	BadArchive = "BadArchive"
	// NoClusterID: the backup does not name its cluster.
	NoClusterID = "NoClusterID"
	// ClusterID: the backup is of another cluster than --cluster-id.
	ClusterID = "ClusterIDMismatch"
	// NodeID: the backup is of another node than --node-id.
	NodeID = "NodeIDMismatch"
	// NotAServer: the backup is of a node with no Raft log.
	NotAServer = "NotAServer"
	// BackupTooNew: a newer sandboxd took the backup.
	BackupTooNew = "BackupTooNew"
	// NoNodeTLS: --node-tls was given, the backup holds no node-tls/, and
	// the folder has no certificate, key and CA to check on their own.
	NoNodeTLS = "NoNodeTLS"
	// NodeTLSMismatch: the files in --node-tls are not the backup's
	// node-tls/ or, when it has none, not this node's certificate from the
	// cell's CA, on its key.
	NodeTLSMismatch = "NodeTLSMismatch"
	// Layout: this environment opens the database or the Raft folder
	// somewhere else than the backup's node did.
	Layout = "LayoutMismatch"
	// WALDirUnusable: this environment's SB_RAFT_WAL_DIR cannot take the
	// Raft log (the setting or the mount).
	WALDirUnusable = "WALDirUnusable"
	// WALDirNotEmpty: the folder SB_RAFT_WAL_DIR names holds something the
	// restore did not write.
	WALDirNotEmpty = "WALDirNotEmpty"
	// ArchiveChanged: a run that did not finish on this disk restored
	// another archive, or its marker names none.
	ArchiveChanged = "ArchiveChanged"
	// NoSpace: the target disk has no room for the one copy of the archive
	// the command reads, or then for the files it restores.
	NoSpace = "NoSpace"
	// NoAdvertise: a run in a pod the Kubernetes operator made
	// (SB_UPGRADE_DRIVER=operator) had no --advertise.
	NoAdvertise = "NoAdvertise"
	// CopyNotPrivate: the target disk's file system cannot keep that copy
	// private (no POSIX owners or modes).
	CopyNotPrivate = "CopyNotPrivate"
	// NoBackupKey: the backup is encrypted, and no --identity given opens
	// it: none was given, it is not one of the backup's recipients, or its
	// KMS key refused this machine.
	NoBackupKey = "NoBackupKey"
)

// Codes are every code above.
var Codes = []string{Checksum, TargetNotEmpty, BadArchive, NoClusterID, ClusterID, NodeID, NotAServer,
	BackupTooNew, NoNodeTLS, NodeTLSMismatch, Layout, WALDirUnusable, WALDirNotEmpty, ArchiveChanged, NoSpace,
	NoAdvertise, CopyNotPrivate, NoBackupKey}

const linePrefix = "sandboxd restore: refused ("

// Line is the last line the command prints when it refuses.
func Line(code, msg string) string {
	return fmt.Sprintf("%s%s): %s", linePrefix, code, msg)
}

// codeShape is what a code looks like. Anything else in the brackets is not
// this contract's line, whatever printed it.
var codeShape = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,63}$`)

// ParseRefusal finds the refusal line in out, the end of the command's
// output: the last line that is one. A code this build does not know is
// returned as it is; the caller decides what to show.
func ParseRefusal(out string) (code, msg string, ok bool) {
	lines := strings.Split(out, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		rest, found := strings.CutPrefix(strings.TrimRight(lines[i], "\r"), linePrefix)
		if !found {
			continue
		}
		code, msg, found = strings.Cut(rest, "): ")
		if found && codeShape.MatchString(code) {
			return code, msg, true
		}
	}
	return "", "", false
}
