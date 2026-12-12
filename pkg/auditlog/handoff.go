package auditlog

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A move carries a sandbox's evidence records to its new worker. Records
// are not signed: a node's records are proven only by walking its chain to
// a head its witness locked, and that walk needs every record in between,
// every other tenant's too. So a copy cannot be proven by pointing at its
// original once the source node is gone. The source instead writes one
// audit_handoff record that lists the carried records by their content hash
// and time, and ships that record's own hash as a witnessed head (a pinned head). The
// target appends an audit_import header, the handoff, then the records,
// each unchanged except for its two links.
//
// The rules live here because three programs must agree on them: the source
// that writes the handoff, the target that checks the bundle before it
// imports, and the offline verifier. Standard library only, like the chain
// rules, so the CLI can use them.

const (
	// KindAuditHandoff is the source's record of what one move carried.
	KindAuditHandoff = "audit_handoff"
	// KindAuditImport is the target's header in front of what it took in.
	KindAuditImport = "audit_import"
	// ReasonMove is the reason on both.
	ReasonMove = "move"

	// MaxCarriedRecords bounds one handoff. It also keeps the import
	// header's list (85 bytes a record: a content hash, "@", the time in
	// Unix nanoseconds, a comma) under MaxLineBytes, so a header is always
	// one line.
	MaxCarriedRecords = 10_000
	// MaxCarriedBytes bounds the JSON of the records one handoff carries.
	MaxCarriedBytes = 8 << 20
)

// carriedKinds is what a move carries: the evidence of what ran with the
// tenant's secrets, all of it low volume by construction. egress and api
// stay behind (high volume; the export carries them); records about the
// node itself, not the sandbox, have no sandbox id and are never selected.
// The literals are the service's kind constants; a service test pins them.
var carriedKinds = map[string]bool{
	"guest_attestation":               true,
	"identity.token_issued":           true,
	"secret_open":                     true,
	"failover_refused":                true,
	"node.decommission_notice":        true,
	"node.snapshot_format_conversion": true,
	KindAuditHandoff:                  true,
	KindAuditImport:                   true,
}

// IsCarriedKind reports whether a move carries records of kind.
func IsCarriedKind(kind string) bool { return carriedKinds[kind] }

// CarriedKinds lists the carried kinds, sorted.
func CarriedKinds() []string {
	out := make([]string, 0, len(carriedKinds))
	for k := range carriedKinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ContentHash is a record's hash without its links: the same on every node
// that holds a copy, because a copy changes only prev_hash and event_hash.
func ContentHash(ev Event) string {
	ev.PrevHash, ev.EventHash = "", ""
	return HashEvent("", ev)
}

// CarriedEntry is how a handoff lists one record: its content hash, "@",
// and its time in Unix nanoseconds. The time is there for retention, which
// cuts an old record to a stub that keeps only its time and links: a stub's
// content can no longer be checked, but its time can, against the list.
func CarriedEntry(ev Event) string {
	return ContentHash(ev) + "@" + strconv.FormatInt(ev.Time.UnixNano(), 10)
}

// splitCarriedEntry reads one entry of the list.
func splitCarriedEntry(e string) (hash string, at time.Time, ok bool) {
	hash, nanos, found := strings.Cut(e, "@")
	if !found || !hashHexRE.MatchString(hash) {
		return "", time.Time{}, false
	}
	n, err := parseCount("time", nanos)
	if err != nil {
		return "", time.Time{}, false
	}
	return hash, time.Unix(0, n).UTC(), true
}

// CarriedHashes lists the entries of carried (CarriedEntry), in order.
func CarriedHashes(carried []Event) []string {
	out := make([]string, len(carried))
	for i, ev := range carried {
		out[i] = CarriedEntry(ev)
	}
	return out
}

// CarryDigest commits to a list of entries in its order.
func CarryDigest(hashes []string) string {
	sum := sha256.Sum256([]byte(strings.Join(hashes, ",")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Handoff is an audit_handoff record's ref.
type Handoff struct {
	// Target is the node the records went to.
	Target string
	// Records is how many records the handoff carried; Digest commits to
	// their entries (CarriedEntry) in chain order.
	Records int
	Digest  string
	// Gaps counts the node-wide gap markers the source wrote while it held
	// the sandbox: some records were lost there, maybe this sandbox's.
	Gaps int64
	// Truncated counts records of carried kinds the backstop left behind.
	Truncated int
	// RetentionDays is how long the source kept audit records before
	// retention could cut them, as it was set at the handoff. It is part of
	// the pinned record, so the node that took the records in cannot change
	// it: a verifier takes no stub of a carried record younger than this.
	// 0: the source never cut records, so no stub is retention's.
	RetentionDays int
}

// MaxRetentionDays bounds a retention a ref names (100 years).
const MaxRetentionDays = 36500

// Retention is RetentionDays as a duration; 0 when records are never cut.
func (h Handoff) Retention() time.Duration {
	return time.Duration(h.RetentionDays) * 24 * time.Hour
}

// Complete reports whether nothing of the carried kinds stayed behind.
func (h Handoff) Complete() bool { return h.Gaps == 0 && h.Truncated == 0 }

// Ref is the fixed-format text the record carries.
func (h Handoff) Ref() string {
	return fmt.Sprintf("target=%s records=%d digest=%s gaps=%d truncated=%d retention=%dd",
		h.Target, h.Records, h.Digest, h.Gaps, h.Truncated, h.RetentionDays)
}

// ImportHeader is an audit_import record's ref.
type ImportHeader struct {
	// Source is the node that wrote the handoff.
	Source string
	// HandoffID, Prev and Hash are the handoff's event id and its two links
	// on the source: with them a reader recomputes the hash the source
	// pinned.
	HandoffID string
	Prev      string
	Hash      string
	// Hashes are the carried records' entries (CarriedEntry: content hash
	// and time), in order; Records is their count.
	Records int
	Hashes  []string
}

// Ref is the fixed-format text the record carries.
func (h ImportHeader) Ref() string {
	return fmt.Sprintf("source=%s handoff=%s prev=%s hash=%s records=%d hashes=%s",
		h.Source, h.HandoffID, h.Prev, h.Hash, h.Records, strings.Join(h.Hashes, ","))
}

var (
	// refTokenRE bounds node ids and event ids in a ref: no spaces or '='.
	refTokenRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,191}$`)
	hashHexRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	digestRE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidRefToken reports whether s can stand in a ref as a node or event id.
func ValidRefToken(s string) bool { return refTokenRE.MatchString(s) }

// parseRef splits "k=v k=v" into exactly the keys want, in that order.
func parseRef(ref string, want ...string) (map[string]string, error) {
	parts := strings.Split(ref, " ")
	if len(parts) != len(want) {
		return nil, fmt.Errorf("ref has %d fields, want %d", len(parts), len(want))
	}
	out := make(map[string]string, len(want))
	for i, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if !ok || k != want[i] {
			return nil, fmt.Errorf("ref field %d is %q, want %s=", i+1, p, want[i])
		}
		out[k] = v
	}
	return out, nil
}

func parseCount(field, v string) (int64, error) {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 10) != v {
		return 0, fmt.Errorf("%s=%q is not a count", field, v)
	}
	return n, nil
}

// ParseHandoff reads an audit_handoff ref.
func ParseHandoff(ref string) (Handoff, error) {
	f, err := parseRef(ref, "target", "records", "digest", "gaps", "truncated", "retention")
	if err != nil {
		return Handoff{}, err
	}
	h := Handoff{Target: f["target"], Digest: f["digest"]}
	if !ValidRefToken(h.Target) {
		return Handoff{}, fmt.Errorf("target=%q is not a node id", h.Target)
	}
	if !digestRE.MatchString(h.Digest) {
		return Handoff{}, fmt.Errorf("digest=%q is not a sha256 digest", h.Digest)
	}
	n, err := parseCount("records", f["records"])
	if err != nil {
		return Handoff{}, err
	}
	if n > MaxCarriedRecords {
		return Handoff{}, fmt.Errorf("records=%d is above the %d a handoff carries", n, MaxCarriedRecords)
	}
	h.Records = int(n)
	if h.Gaps, err = parseCount("gaps", f["gaps"]); err != nil {
		return Handoff{}, err
	}
	t, err := parseCount("truncated", f["truncated"])
	if err != nil {
		return Handoff{}, err
	}
	// A source log never holds this many; the bound keeps the conversion
	// exact on a 32-bit build.
	if t > math.MaxInt32 {
		return Handoff{}, fmt.Errorf("truncated=%d is not a count of records", t)
	}
	h.Truncated = int(t)
	days, ok := strings.CutSuffix(f["retention"], "d")
	r, err := parseCount("retention", days)
	if !ok || err != nil || r > MaxRetentionDays {
		return Handoff{}, fmt.Errorf("retention=%q is not a number of days", f["retention"])
	}
	h.RetentionDays = int(r)
	return h, nil
}

// ParseImportHeader reads an audit_import ref.
func ParseImportHeader(ref string) (ImportHeader, error) {
	f, err := parseRef(ref, "source", "handoff", "prev", "hash", "records", "hashes")
	if err != nil {
		return ImportHeader{}, err
	}
	h := ImportHeader{Source: f["source"], HandoffID: f["handoff"], Prev: f["prev"], Hash: f["hash"]}
	switch {
	case !ValidRefToken(h.Source):
		return ImportHeader{}, fmt.Errorf("source=%q is not a node id", h.Source)
	case !ValidRefToken(h.HandoffID):
		return ImportHeader{}, fmt.Errorf("handoff=%q is not an event id", h.HandoffID)
	case h.Prev != GenesisPrevHash && !hashHexRE.MatchString(h.Prev):
		return ImportHeader{}, fmt.Errorf("prev=%q is not a chain hash", h.Prev)
	case !hashHexRE.MatchString(h.Hash):
		return ImportHeader{}, fmt.Errorf("hash=%q is not a chain hash", h.Hash)
	}
	n, err := parseCount("records", f["records"])
	if err != nil {
		return ImportHeader{}, err
	}
	if n > MaxCarriedRecords {
		return ImportHeader{}, fmt.Errorf("records=%d is above the %d a handoff carries", n, MaxCarriedRecords)
	}
	h.Records = int(n)
	if f["hashes"] != "" {
		h.Hashes = strings.Split(f["hashes"], ",")
	}
	if len(h.Hashes) != h.Records {
		return ImportHeader{}, fmt.Errorf("records=%d but the header lists %d hashes", h.Records, len(h.Hashes))
	}
	for _, x := range h.Hashes {
		if _, _, ok := splitCarriedEntry(x); !ok {
			return ImportHeader{}, fmt.Errorf("hashes holds %q, which is not a content hash and a time", x)
		}
	}
	return h, nil
}

// CheckHandoff checks a handoff record against the header that names it,
// as a target sees it after a copy: hash recomputes from the source links
// the header keeps, the counts and digest agree, and it went to importer.
func CheckHandoff(hdr ImportHeader, handoff Event, importer string) (Handoff, error) {
	if handoff.Kind != KindAuditHandoff {
		return Handoff{}, fmt.Errorf("record %s after the import header is a %q, not the handoff", handoff.EventID, handoff.Kind)
	}
	if handoff.EventID != hdr.HandoffID {
		return Handoff{}, fmt.Errorf("the header names handoff %s, but %s follows it", hdr.HandoffID, handoff.EventID)
	}
	if HashEvent(hdr.Prev, handoff) != hdr.Hash {
		return Handoff{}, fmt.Errorf("handoff %s does not hash to %s from its source links", handoff.EventID, short(hdr.Hash))
	}
	h, err := ParseHandoff(handoff.Ref)
	if err != nil {
		return Handoff{}, fmt.Errorf("handoff %s: %w", handoff.EventID, err)
	}
	if h.Records != hdr.Records {
		return Handoff{}, fmt.Errorf("handoff %s carried %d records, the header lists %d", handoff.EventID, h.Records, hdr.Records)
	}
	if CarryDigest(hdr.Hashes) != h.Digest {
		return Handoff{}, fmt.Errorf("the header's hash list does not match handoff %s's digest", handoff.EventID)
	}
	if importer != "" && h.Target != importer {
		return Handoff{}, fmt.Errorf("handoff %s went to %s, but %s imported it", handoff.EventID, h.Target, importer)
	}
	return h, nil
}

// CheckCarry is the target's check of a bundle before it imports: the
// handoff still carries its source links, and carried is exactly what it
// lists. It returns the handoff's ref and the hash list for the header.
func CheckCarry(handoff Event, carried []Event) (Handoff, []string, error) {
	if handoff.Kind != KindAuditHandoff {
		return Handoff{}, nil, fmt.Errorf("the bundle's handoff is a %q record", handoff.Kind)
	}
	if strings.TrimSpace(handoff.PrevHash) == "" || handoff.EventHash != HashEvent(handoff.PrevHash, handoff) {
		return Handoff{}, nil, errors.New("the bundle's handoff does not hash to its own event_hash")
	}
	h, err := ParseHandoff(handoff.Ref)
	if err != nil {
		return Handoff{}, nil, err
	}
	if h.Records != len(carried) {
		return Handoff{}, nil, fmt.Errorf("the handoff lists %d records, the bundle carries %d", h.Records, len(carried))
	}
	hashes := CarriedHashes(carried)
	if CarryDigest(hashes) != h.Digest {
		return Handoff{}, nil, errors.New("the carried records do not match the handoff's digest")
	}
	return h, hashes, nil
}

// HandoffSandboxKey names a sandbox's lifetime in a pinned head's note
// (pkg/auditwitness HandoffNote): a plain sha256 under a fixed prefix, not
// a keyed hash, because a verifier holding the target's records must compute
// the same key with no secret. So the witness bucket, which an outside
// auditor may read, lists no sandbox ids; but anyone who knows an id can
// compute its key, and tell which notes are that sandbox's.
func HandoffSandboxKey(sandboxID, incarnationID string) string {
	sum := sha256.Sum256([]byte("aerolvm-handoff-sandbox|" + sandboxID + "|" + incarnationID))
	return "sha256:" + hex.EncodeToString(sum[:])
}
