package cluster

import (
	"fmt"
	"unicode"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/internal/identity"
)

// safeToPrint reports whether s can be shown to an operator as it is: in
// a log line, the audit record or a terminal. It must be valid UTF-8 (a
// lone 0x9B is a terminal's CSI), with no control character (C0, C1 or
// DEL), no format character and no line or paragraph separator. The
// format characters (Cf) hold the bidi controls, which reorder what a
// terminal shows, and the invisible ones such as U+200B, with which two
// names that differ look the same.
//
// A value an apply checks with it must never be checked more strictly by
// a later build without a new FSM gate: replicas that replay an old entry
// would then decide it unlike those that applied it.
func safeToPrint(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// MaxSignedCreatedByLen bounds a signed token record's created_by.
const MaxSignedCreatedByLen = 256

// CheckSignedCreatedBy checks the created_by of a token record a
// customer's gateway signed (Phase 4i): 1 to MaxSignedCreatedByLen bytes
// that are safe to print. A server sets created_by from the caller's own
// principal id, so it is short and plain; a gateway's comes in the
// record it sends, and it lands in every server's memory and snapshot,
// every data node's mirror and Aerol's audit record. The apply checks it
// for signed records only: none exists before signedTokensFSMOpsVersion,
// so no replayed entry is judged by it.
func CheckSignedCreatedBy(s string) error {
	if s == "" || len(s) > MaxSignedCreatedByLen {
		return fmt.Errorf("%w: created_by of %d bytes, want 1 to %d", identity.ErrInvalidTokenRecord, len(s), MaxSignedCreatedByLen)
	}
	if !safeToPrint(s) {
		return fmt.Errorf("%w: created_by is not printable text", identity.ErrInvalidTokenRecord)
	}
	return nil
}
