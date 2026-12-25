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
// The list says what to refuse, not what to take: a bank's users have
// names in every script (Nguyễn, Arabic, Hebrew, Devanagari, Thai), and
// an allow list of scripts would refuse some of them.
//
// The paths before the log run SafeToPrint, which is fixedPrintable plus
// Go's tables, so it also knows a format character a later Unicode adds.
// It may refuse more on a newer build; that is safe there, since a
// refused write adds nothing to the log.

// fixedDenyRanges is what the apply refuses, from Unicode 15.1 (15.0, in
// Go's tables, has the same code points in these classes): controls (Cc),
// format characters (Cf, the bidi controls among them), the line and
// paragraph separators (Zl, Zp), the other default-ignorable code points
// (invisible fillers, variation selectors, tags) and private use (Co).
// The noncharacters U+xFFFE and U+xFFFF of every plane are refused by
// fixedDenied's arithmetic, the rest of them (U+FDD0 to U+FDEF) here.
// Never widen or narrow it without a new FSM gate: replicas that replay
// old entries would decide them unlike those that applied them.
// TestFixedDenyCoversTheTables checks it against this build's tables.
var fixedDenyRanges = [...]struct{ lo, hi rune }{
	{0x0000, 0x001F},    // C0 controls (ESC starts a terminal sequence)
	{0x007F, 0x009F},    // DEL and the C1 controls (U+009B is CSI)
	{0x00AD, 0x00AD},    // soft hyphen
	{0x034F, 0x034F},    // combining grapheme joiner
	{0x0600, 0x0605},    // Arabic number signs (Cf)
	{0x061C, 0x061C},    // Arabic letter mark (bidi)
	{0x06DD, 0x06DD},    // Arabic end of ayah (Cf)
	{0x070F, 0x070F},    // Syriac abbreviation mark (Cf)
	{0x0890, 0x0891},    // Arabic pound and piastre marks above (Cf)
	{0x08E2, 0x08E2},    // Arabic disputed end of ayah (Cf)
	{0x115F, 0x1160},    // Hangul choseong and jungseong fillers
	{0x17B4, 0x17B5},    // Khmer inherent vowels
	{0x180B, 0x180F},    // Mongolian variation selectors and vowel separator
	{0x200B, 0x200F},    // zero width space, ZWNJ, ZWJ, LRM, RLM
	{0x2028, 0x202E},    // line and paragraph separators, bidi embeddings and overrides
	{0x2060, 0x206F},    // word joiner, invisible operators, bidi isolates
	{0x3164, 0x3164},    // Hangul filler
	{0xE000, 0xF8FF},    // private use
	{0xFDD0, 0xFDEF},    // noncharacters
	{0xFE00, 0xFE0F},    // variation selectors
	{0xFEFF, 0xFEFF},    // zero width no-break space (BOM)
	{0xFFA0, 0xFFA0},    // halfwidth Hangul filler
	{0xFFF0, 0xFFFB},    // reserved default-ignorables, interlinear annotation
	{0x110BD, 0x110BD},  // Kaithi number sign (Cf)
	{0x110CD, 0x110CD},  // Kaithi number sign above (Cf)
	{0x13430, 0x1343F},  // Egyptian hieroglyph format controls
	{0x1BCA0, 0x1BCA3},  // shorthand format controls
	{0x1D173, 0x1D17A},  // musical symbol format controls
	{0xE0000, 0xE0FFF},  // tags, variation selectors supplement, reserved
	{0xF0000, 0x10FFFF}, // supplementary private use areas
}

// fixedDenied reports whether the apply refuses r. It reads no Unicode
// table, so every build decides it alike.
func fixedDenied(r rune) bool {
	if r&0xFFFE == 0xFFFE { // U+xFFFE and U+xFFFF: noncharacters
		return true
	}
	for _, rg := range fixedDenyRanges {
		if r >= rg.lo && r <= rg.hi {
			return true
		}
	}
	return false
}

// fixedPrintable reports whether s is valid UTF-8 with no fixedDenied
// code point. The UTF-8 check comes first: a range loop reads a bad byte
// as U+FFFD, which is printable, and a lone 0x9B is a terminal's CSI.
func fixedPrintable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if fixedDenied(r) {
			return false
		}
	}
	return true
}

// printTables are the classes SafeToPrint refuses by this build's tables:
// the classes fixedDenyRanges holds as Unicode 15.1 has them.
var printTables = []*unicode.RangeTable{
	unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Bidi_Control,
	unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector,
	unicode.Noncharacter_Code_Point, unicode.Co,
}

// SafeToPrint reports whether s can be shown to an operator as it is:
// fixedPrintable, and no code point this build's tables put in
// printTables. The format characters hold the bidi controls, which
// reorder what a terminal shows, and the invisible ones such as U+200B,
// with which two names that differ look the same. It refuses all that
// fixedPrintable refuses, so a write it takes is never refused by the
// apply's text rule. Never call it in an apply (see above).
func SafeToPrint(s string) bool {
	if !fixedPrintable(s) {
		return false
	}
	for _, r := range s {
		if unicode.In(r, printTables...) {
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
