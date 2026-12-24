package cluster

import (
	"fmt"
	"unicode"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/internal/identity"
)

// Two text rules for what an operator is shown: a name a gateway or the
// console sends, which lands in every server's state and the audit record.
//
// The apply uses fixedPrintable, which reads no Unicode table. Go's tables
// follow the Unicode version of its release: a Go bump can move a code
// point into or out of a class (Cf, Bidi_Control). Servers on two Go
// builds during a rolling upgrade would then apply one entry two ways,
// and replicas would differ. A fixed list of ranges decides the same on
// every build.
//
// The paths before the log also run SafeToPrint, which reads Go's tables
// and so knows the newest format characters. It may refuse more on a
// newer build; that is safe there, since a refused write adds nothing to
// the log.

// fixedPrintableRanges is what the apply takes: printable ASCII and the
// letters of a few scripts that hold no control, format or separator
// character (Unicode 15.1). Never widen or narrow it without a new FSM
// gate: replicas that replay old entries would decide them unlike those
// that applied them.
var fixedPrintableRanges = [...]struct{ lo, hi rune }{
	{0x0020, 0x007E}, // printable ASCII
	{0x00A0, 0x00AC}, // Latin-1 signs; not U+00AD, the soft hyphen (Cf)
	{0x00AE, 0x024F}, // Latin-1 letters, Latin Extended-A and -B
	{0x0370, 0x03FF}, // Greek and Coptic
	{0x0400, 0x04FF}, // Cyrillic
	{0x3040, 0x30FF}, // Hiragana and Katakana
	{0x4E00, 0x9FFF}, // CJK Unified Ideographs
	{0xAC00, 0xD7A3}, // Hangul syllables
}

// fixedPrintable reports whether s is made only of fixedPrintableRanges.
// A byte that is not UTF-8 (a lone 0x9B is a terminal's CSI) reads as
// U+FFFD, which no range holds. It reads no Unicode table, so every build
// decides it alike.
func fixedPrintable(s string) bool {
	for _, r := range s {
		ok := false
		for _, rg := range fixedPrintableRanges {
			if r >= rg.lo && r <= rg.hi {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// SafeToPrint reports whether s can be shown to an operator as it is, by
// this build's Unicode tables: valid UTF-8, with no control character (C0,
// C1 or DEL), no format character and no line or paragraph separator. The
// format characters (Cf) hold the bidi controls, which reorder what a
// terminal shows, and the invisible ones such as U+200B, with which two
// names that differ look the same. Never call it in an apply (see above).
func SafeToPrint(s string) bool {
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
// of fixedPrintable text. A server sets created_by from the caller's own
// principal id, so it is short and plain; a gateway's comes in the record
// it sends, and it lands in every server's memory and snapshot, every data
// node's mirror and Aerol's audit record. The apply checks it for signed
// records only: none exists before signedTokensFSMOpsVersion, so no
// replayed entry is judged by it. The route also runs SafeToPrint.
func CheckSignedCreatedBy(s string) error {
	if s == "" || len(s) > MaxSignedCreatedByLen {
		return fmt.Errorf("%w: created_by of %d bytes, want 1 to %d", identity.ErrInvalidTokenRecord, len(s), MaxSignedCreatedByLen)
	}
	if !fixedPrintable(s) {
		return fmt.Errorf("%w: created_by is not printable text", identity.ErrInvalidTokenRecord)
	}
	return nil
}
