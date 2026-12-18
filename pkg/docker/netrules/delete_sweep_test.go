package netrules

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// alwaysDeletes answers every Delete with success, as a fake or a broken
// backend may, and Exists with what it is told.
type alwaysDeletes struct {
	present bool
	deletes int
}

func (a *alwaysDeletes) Exists(string, string, ...string) (bool, error) { return a.present, nil }
func (a *alwaysDeletes) Insert(string, string, int, ...string) error    { return nil }
func (a *alwaysDeletes) Delete(string, string, ...string) error         { a.deletes++; return nil }

// TestDeleteUntilGoneIsBounded: a backend that answers every delete with
// success can no longer spin the sweep for good. Past maxDupSweep deletes
// it asks whether the rule is still there: gone ends the sweep, present is
// an error.
func TestDeleteUntilGoneIsBounded(t *testing.T) {
	gone := &alwaysDeletes{}
	if err := NewWithBackend(gone).deleteUntilGone("filter", "C", "-j", "X"); err != nil || gone.deletes != maxDupSweep+1 {
		t.Fatalf("gone: err=%v after %d deletes", err, gone.deletes)
	}
	stuck := &alwaysDeletes{present: true}
	err := NewWithBackend(stuck).deleteUntilGone("filter", "C", "-j", "X")
	if err == nil || !strings.Contains(err.Error(), "still holds") || errors.Is(err, nil) {
		t.Fatalf("stuck: %v", err)
	}
}

// missesListing answers the first misses deletes as the netlink backend does
// when the rule listing it matched against missed the rule (raw ENOENT,
// nothing deleted), and then deletes for real; Exists always reads true.
type missesListing struct {
	memBackend
	misses  int
	deletes int
}

func (b *missesListing) Delete(table, chain string, spec ...string) error {
	b.deletes++
	if b.deletes <= b.misses {
		return syscall.ENOENT
	}
	return b.memBackend.Delete(table, chain, spec...)
}

// TestDeleteUntilGoneRetriesAMissedListing: a netlink delete whose rule
// listing was read while another address's commit landed can miss the
// rule (the kernel test of F8 met it 1-3 times in 1200 clears). Exists,
// read after, still finds it: the sweep deletes again, a bounded number
// of times, instead of failing the clear and leaving the rule on the
// address for the next sandbox given it.
func TestDeleteUntilGoneRetriesAMissedListing(t *testing.T) {
	spec := []string{"-s", "10.0.0.9/32", "-d", "10.96.0.10/32", "-j", "ACCEPT"}
	for _, tc := range []struct {
		name    string
		misses  int
		wantErr bool
		deletes int
	}{
		// The miss, then the delete, then the sweep's "gone" answer.
		{"one missed listing", 1, false, 3},
		{"as many as the bound", missedDeleteRetries, false, missedDeleteRetries + 2},
		// A rule that every delete misses: the clear fails, as before.
		{"bounded", 100, true, missedDeleteRetries + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &missesListing{misses: tc.misses}
			_ = b.Insert("filter", "C", 2, spec...)
			err := NewWithBackend(b).deleteUntilGone("filter", "C", spec...)
			if (err != nil) != tc.wantErr || b.deletes != tc.deletes {
				t.Fatalf("err=%v after %d deletes; want error %v after %d", err, b.deletes, tc.wantErr, tc.deletes)
			}
			if left, _ := b.Exists("filter", "C", spec...); left == !tc.wantErr {
				t.Fatalf("rule left = %v", left)
			}
		})
	}
	// Another error with the rule still there keeps failing at once.
	sticky := &stickyDeleteFailBackend{}
	_ = sticky.Insert("filter", "C", 2, spec...)
	if err := NewWithBackend(sticky).deleteUntilGone("filter", "C", spec...); err == nil || !strings.Contains(err.Error(), "delete boom") {
		t.Fatalf("sticky: %v", err)
	}
}
