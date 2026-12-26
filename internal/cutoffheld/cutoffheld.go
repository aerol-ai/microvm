// Package cutoffheld holds the creates a gateway made from a cut-off share
// it holds (internal/cluster cutoff_holder.go), and the one rule about
// them: no create is written to a held share until the cell can account
// for one made under an older cell generation (the cut-off note, 10.1 and
// 14.2).
//
// The rule lives in its own package so the compiler keeps it, not a test.
// Code in package cluster cannot reach the list inside a Records. It can
// only read it, copy the whole value, or call Add, and Add refuses every
// create while Accounting is false. A plain slice field would be open to
// any code in package cluster: an assignment, a pointer to the field, an
// unkeyed struct literal or a function literal could each write a create
// that a source scan might miss.
//
// UnmarshalJSON reads a list back: a holder's state file, or a gateway's
// report on the leader. It is not a way to add a create.
package cutoffheld

import (
	"encoding/json"
	"errors"
	"slices"
)

// Accounting says the cell can account for creates made from a share of
// an older cell generation (10.1). With it, the FSM keeps such a share by
// (generation, holder, share_seq), counts its whole amount in unknown, and
// settles each record through the restore flow (the cut-off note, 14.2).
//
// It is false. The leader never acks an old-generation share that has
// creates: the gateway keeps it, and the cell does not count it
// (cluster's cutoffLinkLeader.oldShareLocked). That is safe only while no
// create is ever written to a held share. The gateway part (PR D) writes
// the first one, so it must build the accounting and turn this on.
// cluster's TestCutoffRecordsWaitForOldGenerationAccounting fails when this
// changes.
const Accounting = false

// ErrNeedAccounting refuses a create on a held share while the cell cannot
// account for one made under an older generation.
var ErrNeedAccounting = errors.New("cut-off holder: no create is written to a share before the cell accounts for old-generation shares (cut-off note 10.1, 14.2)")

// Records is a list of creates. The zero value is empty. No method changes
// a list in place, so a copy of the value is safe to keep or send.
type Records[T any] struct {
	list []T
}

// Len is the number of creates.
func (r Records[T]) Len() int { return len(r.list) }

// Items returns a copy of the creates; nil when there are none.
func (r Records[T]) Items() []T { return slices.Clone(r.list) }

// IsZero reports an empty list, so a field tagged omitzero leaves it out
// of the JSON as omitempty left out an empty slice.
func (r Records[T]) IsZero() bool { return len(r.list) == 0 }

// Add returns the list with x added. It refuses while Accounting is false,
// and then returns the list unchanged.
func (r Records[T]) Add(x T) (Records[T], error) {
	if !Accounting {
		return r, ErrNeedAccounting
	}
	return Records[T]{list: append(slices.Clone(r.list), x)}, nil
}

// MarshalJSON writes the list as a JSON array, the shape of the slice it
// replaced.
func (r Records[T]) MarshalJSON() ([]byte, error) { return json.Marshal(r.list) }

// UnmarshalJSON reads a JSON array, or null.
func (r *Records[T]) UnmarshalJSON(b []byte) error {
	var list []T
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	r.list = list
	return nil
}
