package isolate

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

// JitlessMinWorkerd is the first workerd release that starts under V8's
// --jitless (cloudflare/workerd#7907; #2358). An older one asserts that
// the WebAssembly global exists when it sets up a context, --jitless
// removes that global, and the process aborts before it serves.
const JitlessMinWorkerd = "v1.20261025.1"

// jitlessMinWorkerdDate is JitlessMinWorkerd's date as workerd --version
// prints it. A release's version is its date: v1.20260717.1 prints
// "workerd 2026-07-17".
const jitlessMinWorkerdDate = "2026-10-25"

var workerdVersionLine = regexp.MustCompile(`^workerd (\d{4}-\d{2}-\d{2})$`)

// runWorkerdVersion runs workerd --version; tests stand it in.
var runWorkerdVersion = func(ctx context.Context, path string) ([]byte, error) {
	return exec.CommandContext(ctx, path, "--version").Output()
}

// WorkerdVersion answers the release date the workerd binary at path
// reports, such as "2026-07-17".
func WorkerdVersion(ctx context.Context, path string) (string, error) {
	out, err := runWorkerdVersion(ctx, path)
	if err != nil {
		return "", fmt.Errorf("isolate: %s --version: %w", path, err)
	}
	first, _, _ := strings.Cut(string(out), "\n")
	m := workerdVersionLine.FindStringSubmatch(strings.TrimSpace(first))
	if m == nil {
		return "", fmt.Errorf("isolate: %s --version printed %q, not \"workerd <date>\"", path, first)
	}
	return m[1], nil
}

// WorkerdRunsJitless reports whether a workerd of that release date starts
// under --jitless.
func WorkerdRunsJitless(date string) bool { return date >= jitlessMinWorkerdDate }
