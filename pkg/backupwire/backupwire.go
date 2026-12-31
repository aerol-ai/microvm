// Package backupwire is the contract of the online backup route between
// the server that answers it, the aerolvm CLI and the operator's backup
// job: the path, and the headers that describe the archive the answer
// streams. Each client checks the archive's SHA-256 against HeaderSHA256
// before it keeps the file, so a name here is never renamed.
package backupwire

import (
	"fmt"
	"net/url"
	"time"
)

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

// ContentTypeEncrypted is the answer's type when the server encrypted the
// archive (HeaderFormat FormatEncrypted): an age file, which has no
// registered type.
const ContentTypeEncrypted = "application/octet-stream"

// The archive's formats, as HeaderFormat names them (pkg/backupcrypt).
const (
	// FormatPlain is a gzipped tar. A server older than #2667 sends no
	// HeaderFormat, and its archive is this.
	FormatPlain = "tar.gz"
	// FormatEncrypted is a gzipped tar inside an age v1 file, encrypted
	// for the server's SB_BACKUP_RECIPIENTS.
	FormatEncrypted = "tar.gz+age"
)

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
	// HeaderFormat is FormatPlain or FormatEncrypted. The SHA-256 is of
	// the bytes sent either way.
	HeaderFormat = "X-Aerolvm-Backup-Format"
	// HeaderRecipients names the keys an encrypted archive opens with:
	// name=key pairs, separated by commas: an X25519 key (age1...), a
	// post-quantum key's fingerprint (age1pq-sha256:...), or
	// awskms:<key ARN>. No secret; absent when plain.
	HeaderRecipients = "X-Aerolvm-Backup-Recipients"
)

// FormatOf is the format an answer's headers name: FormatPlain when the
// server sent none.
func FormatOf(h interface{ Get(string) string }) string {
	if f := h.Get(HeaderFormat); f != "" {
		return f
	}
	return FormatPlain
}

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

// The bucket layout, agreed with Aerol's hosting side (gap row R5): one
// bucket per region, and each cell's backups under
// cells/<the cell's namespace>/. The writer is one IAM role per hosting
// cluster, reached through EKS Pod Identity, which tags each session with
// the pod's namespace; the role's policy names
// cells/${aws:PrincipalTag/kubernetes-namespace}/*. So a key of any other
// shape is refused at the bucket, and a cell can never write, or read,
// another cell's backups. TestS3Key pins the shape: change it only with
// the hosting side.
const S3CellsPrefix = "cells/"

// S3TimeFormat names a backup by the UTC second it was taken, so a
// listing of one cell's prefix is in time order.
const S3TimeFormat = "20060102T150405Z"

// The object's user metadata (x-amz-meta-*). A restore needs the SHA-256
// (`sandboxd restore --bootstrap --sha256`); the rest say what the
// archive holds without opening it.
const (
	S3MetaSHA256    = "sha256"
	S3MetaNode      = "node"
	S3MetaRaftIndex = "raft-index"
	S3MetaRaftTerm  = "raft-term"
	// S3MetaFormat is HeaderFormat: tar.gz, or tar.gz+age. An object with
	// none is an older job's, and plain.
	S3MetaFormat = "format"
	// S3MetaRecipients is HeaderRecipients as the server sent it, on an
	// encrypted backup: the recipients' names and IDs (fingerprints of
	// post-quantum keys), never a secret. The restore drill compares them
	// with the cell's expected set.
	S3MetaRecipients = "recipients"
)

// S3CellPrefix is the prefix that holds the backups of the cell in
// namespace: the one prefix its writer may reach.
func S3CellPrefix(namespace string) (string, error) {
	if !dnsLabel(namespace) {
		return "", fmt.Errorf("namespace %q is not a Kubernetes namespace name", namespace)
	}
	return S3CellsPrefix + namespace + "/", nil
}

// S3Key is the object a backup of nodeID taken at at is stored as.
func S3Key(namespace, nodeID string, at time.Time) (string, error) {
	prefix, err := S3CellPrefix(namespace)
	if err != nil {
		return "", err
	}
	if !nodeName(nodeID) {
		return "", fmt.Errorf("node %q cannot name a backup object", nodeID)
	}
	return prefix + at.UTC().Format(S3TimeFormat) + "-" + nodeID + ".tar.gz", nil
}

// dnsLabel reports whether s is an RFC 1123 label, as every Kubernetes
// namespace name is.
func dnsLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// nodeName reports whether id is safe in an object key: letters, digits,
// '.', '_' and '-', not starting with '.'. Every node id the operator
// gives a server (<cluster>-server-<i>) is.
func nodeName(id string) bool {
	if id == "" || len(id) > 253 || id[0] == '.' {
		return false
	}
	for _, c := range id {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// S3EncryptedSuffix ends the key of an encrypted backup's object
// (FormatEncrypted): S3Key's name, then .age, as the server names the
// file.
const S3EncryptedSuffix = ".age"

// S3KeyFor is S3Key for an archive of format: an encrypted one ends in
// S3EncryptedSuffix.
func S3KeyFor(namespace, nodeID string, at time.Time, format string) (string, error) {
	key, err := S3Key(namespace, nodeID, at)
	if err != nil || format != FormatEncrypted {
		return key, err
	}
	return key + S3EncryptedSuffix, nil
}
