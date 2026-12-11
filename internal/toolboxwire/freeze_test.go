package toolboxwire

import (
	"strings"
	"testing"
)

// Agents already running in sandboxes answer with these exact texts, and
// hosts already in the field match the phrases in them: a change here
// would make a host misread an agent.
func TestFreezeAnswersKeepTheirText(t *testing.T) {
	if RootOverlayFreezeError != "freeze_fs: the root is a writable overlay; its changes are on the overlay disk" {
		t.Fatalf("RootOverlayFreezeError = %q: agents in the field send the old text", RootOverlayFreezeError)
	}
	if RootOverlaySyncedError != RootOverlayFreezeError+"; the guest synced its disks" {
		t.Fatalf("RootOverlaySyncedError = %q", RootOverlaySyncedError)
	}
	for _, answer := range []string{RootOverlayFreezeError, RootOverlaySyncedError} {
		if !strings.Contains(answer, RootOverlayRefusal) {
			t.Fatalf("%q lacks the refusal phrase %q", answer, RootOverlayRefusal)
		}
	}
	if strings.Contains(RootOverlayFreezeError, RootOverlaySynced) || !strings.Contains(RootOverlaySyncedError, RootOverlaySynced) {
		t.Fatal("only the synced answer may carry the synced phrase")
	}
}
