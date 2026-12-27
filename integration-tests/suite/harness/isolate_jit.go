package harness

import (
	"fmt"
	"strconv"
	"strings"
)

// CheckIsolateJitMode decides UC-109's V8 mode check. It returns nil when
// the row passes and the reason when it fails.
//
// wantJitless comes from the scenario (CapIsolateJitless), never from the
// node. If the check took the wanted mode from the node, a node whose
// SB_ISOLATE_JITLESS line was dropped or misspelt would run the JIT, want
// "object", get "object", and pass as a second JIT row.
//
// nodeValue is the last SB_ISOLATE_JITLESS value in the node's sandboxd.env
// ("" when there is none). sandboxd reads it like getEnvBool: spaces trimmed,
// then strconv.ParseBool, and the default (false, the JIT) when it is empty
// or ParseBool cannot read it. A value sandboxd cannot read fails here, even
// when the default happens to be the wanted mode: the scenario wrote it, so
// it is a typo.
//
// answer and fetchErr are the jailed group's reply to "typeof WebAssembly".
// Jitless V8 has no WebAssembly global, so it answers "undefined"; with the
// JIT it answers "object". The node's setting is checked first: a mismatch
// there says why the answer will be wrong, which the answer alone cannot.
func CheckIsolateJitMode(wantJitless bool, nodeValue, answer string, fetchErr error) error {
	nodeJitless := false
	if v := strings.TrimSpace(nodeValue); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("node's SB_ISOLATE_JITLESS=%q is not a value sandboxd can read, so sandboxd runs the default (the JIT)", nodeValue)
		}
		nodeJitless = b
	}
	if nodeJitless != wantJitless {
		return fmt.Errorf("node's SB_ISOLATE_JITLESS=%q means jitless=%t, but the scenario wants jitless=%t: the setting did not land on the node", nodeValue, nodeJitless, wantJitless)
	}
	want := "object"
	if wantJitless {
		want = "undefined"
	}
	if fetchErr != nil {
		return fmt.Errorf("ask the jailed group for typeof WebAssembly (want %q): %v", want, fetchErr)
	}
	if answer == "" {
		return fmt.Errorf("jailed group gave an empty answer for typeof WebAssembly, want %q", want)
	}
	if answer != want {
		return fmt.Errorf("typeof WebAssembly in the jailed group = %q, want %q (jitless=%t)", answer, want, wantJitless)
	}
	return nil
}
