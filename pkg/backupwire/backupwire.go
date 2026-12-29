// Package backupwire is the contract of the online backup route between
// the server that answers it, the aerolvm CLI and the operator's backup
// job: the path, and the headers that describe the archive the answer
// streams. Each client checks the archive's SHA-256 against HeaderSHA256
// before it keeps the file, so a name here is never renamed.
package backupwire

import "net/url"

// PathSuffix follows /v1/cluster/nodes/{id}. A POST there makes the named
// server write a backup of itself, while it runs, and answers with it.
const PathSuffix = "/backup"

// Path is the route for the server nodeID.
func Path(nodeID string) string {
	return "/v1/cluster/nodes/" + url.PathEscape(nodeID) + PathSuffix
}

// ContentType is the answer's type: a gzipped tar, as `sandboxd backup`
// writes it and `sandboxd restore` reads it.
const ContentType = "application/gzip"

// The headers of a 200 answer. They are sent before the body, with a
// Content-Length: the server writes the whole archive before it answers.
const (
	// HeaderSHA256 is the archive's SHA-256, in lower-case hex. A client
	// that got other bytes keeps nothing.
	HeaderSHA256 = "X-Aerolvm-Backup-Sha256"
	// HeaderNode is the node the archive is of.
	HeaderNode = "X-Aerolvm-Backup-Node"
	// HeaderRaftIndex and HeaderRaftTerm are the Raft snapshot the archive
	// holds: the cell's records up to that index.
	HeaderRaftIndex = "X-Aerolvm-Backup-Raft-Index"
	HeaderRaftTerm  = "X-Aerolvm-Backup-Raft-Term"
)

// ValidSHA256 reports whether s is a SHA-256 as HeaderSHA256 carries it.
func ValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
