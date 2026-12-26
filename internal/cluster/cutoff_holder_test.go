package cluster

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/aerol-ai/microvm/internal/cutoffheld"
)

// holderTake hands h an answer as the leader's, on its own session.
func holderTake(h *cutoffHolder, a *LinkCutoffAnswer) {
	h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}, Cutoff: a})
}

// TestCutoffHolderRefsNameTheGeneration: a return or an ack acts on the
// held share only when it names the share's generation, or none (a leader
// of an older build). After a restore the same share_seq can name a share
// from before it and one from after it (10.1), so a ref meant for one
// must never return or drop the other.
func TestCutoffHolderRefsNameTheGeneration(t *testing.T) {
	a, b := genID('a'), genID('b')
	for _, tc := range []struct {
		name string
		gen  string
		acts bool
	}{
		{"the share's generation", b, true},
		{"no generation, from an older leader", "", true},
		{"another generation, same share_seq", a, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHolder(t, b)
			holderTake(h, &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: 7},
				Generation: b, LifeSeconds: 600}})
			if st := h.state(); st.Share == nil || st.Share.Generation != b {
				t.Fatalf("no share to start: %+v", st)
			}
			ref := &CutoffShareRef{HolderID: h.id, ShareSeq: 7, Generation: tc.gen}
			holderTake(h, &LinkCutoffAnswer{Return: ref})
			if got := h.state().Returned; got != tc.acts {
				t.Fatalf("after the return: returned %v, want %v", got, tc.acts)
			}
			if !tc.acts {
				// Returned by a ref in its own generation, so the ack is
				// the only thing left to test.
				holderTake(h, &LinkCutoffAnswer{Return: &CutoffShareRef{HolderID: h.id, ShareSeq: 7, Generation: b}})
				if !h.state().Returned {
					t.Fatal("the share's own return did not land")
				}
			}
			holderTake(h, &LinkCutoffAnswer{Acked: ref})
			if forgot := h.state().Share == nil; forgot != tc.acts {
				t.Fatalf("after the ack: forgot the share %v, want %v: %+v", forgot, tc.acts, h.state())
			}
		})
	}
}

// TestCutoffRecordsWaitForOldGenerationAccounting pins main's 2b-2
// decision (Option A): no create is written to a held share until the
// cell can account for one held from before a restore (10.1, 14.2). This
// build's leader never acks such a share once it has creates, and never
// counts it. The gateway part (PR D) writes the first create, so it must
// build that accounting first.
//
// The compiler keeps the rule. A held share's creates live in a
// cutoffheld.Records, whose only writer is its Add, and Add refuses while
// cutoffheld.Accounting is false. This test fails if the switch is turned
// on, if a create lands on a held share anyway, or if a struct that
// carries a held share's creates keeps them as any other type.
func TestCutoffRecordsWaitForOldGenerationAccounting(t *testing.T) {
	if cutoffheld.Accounting {
		t.Fatal("cutoffheld.Accounting is on. Turn it on only with the old-generation accounting " +
			"(cut-off note 10.1 and 14.2): the FSM keeps a share from before a restore by generation, holder " +
			"and share_seq, counts its amount in unknown, and settles its records through the restore flow, " +
			"and the leader's oldShareLocked acks it with an op. Then replace this test with tests of that.")
	}
	b := genID('b')
	dir := t.TempDir()
	h, err := openCutoffHolder(dir, false, func() string { return b }, nil)
	if err != nil {
		t.Fatal(err)
	}
	holderTake(h, &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: 7},
		Generation: b, LifeSeconds: 600}})
	h.mu.Lock()
	_, err = h.st.Records.Add(CutoffShareRecord{SandboxID: "sb-1", IncarnationID: "inc-1", WorkerID: "w1", Amount: csAmount(1, 1000, 1024)})
	h.mu.Unlock()
	if !errors.Is(err, cutoffheld.ErrNeedAccounting) {
		t.Fatalf("adding a create to the held share = %v, want %v", err, cutoffheld.ErrNeedAccounting)
	}
	if st := h.state(); st.Records.Len() != 0 || st.Share == nil {
		t.Fatalf("the refused create changed the share: %+v", st)
	}
	again, err := openCutoffHolder(dir, false, func() string { return b }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st := again.state(); st.Records.Len() != 0 {
		t.Fatalf("the refused create reached the disk: %+v", st)
	}

	// Each place a held share's creates are kept: the holder's state file
	// and the report on the wire. A field that keeps them as anything but a
	// cutoffheld.Records would let code in this package write one.
	want := reflect.TypeFor[cutoffheld.Records[CutoffShareRecord]]()
	for _, typ := range []reflect.Type{reflect.TypeFor[cutoffShareState](), reflect.TypeFor[LinkCutoffHeld]()} {
		if f, ok := typ.FieldByName("Records"); !ok || f.Type != want {
			t.Errorf("%s.Records is not a %s", typ.Name(), want)
		}
		for i := range typ.NumField() {
			f := typ.Field(i)
			if f.Type != want && keepsCutoffRecords(f.Type, want, map[reflect.Type]bool{}) {
				t.Errorf("%s.%s keeps creates as %s, not as %s. A create could then be written to a held share without "+
					"cutoffheld's Add, which waits for the old-generation accounting.", typ.Name(), f.Name, f.Type, want)
			}
		}
	}
}

// keepsCutoffRecords reports whether a value of type t can hold a
// CutoffShareRecord outside a cutoffheld.Records (want): the record
// itself, or one inside a slice, array, map, pointer, channel or struct.
func keepsCutoffRecords(t, want reflect.Type, seen map[reflect.Type]bool) bool {
	if t == want || seen[t] {
		return false
	}
	seen[t] = true
	if t == reflect.TypeFor[CutoffShareRecord]() {
		return true
	}
	switch t.Kind() {
	case reflect.Slice, reflect.Array, reflect.Pointer, reflect.Chan:
		return keepsCutoffRecords(t.Elem(), want, seen)
	case reflect.Map:
		return keepsCutoffRecords(t.Key(), want, seen) || keepsCutoffRecords(t.Elem(), want, seen)
	case reflect.Struct:
		for i := range t.NumField() {
			if keepsCutoffRecords(t.Field(i).Type, want, seen) {
				return true
			}
		}
	}
	return false
}

// csRecords is a held share's creates as a state file or a report carries
// them. A test cannot add one any other way: cutoffheld's Add refuses.
func csRecords(t *testing.T, recs ...CutoffShareRecord) cutoffheld.Records[CutoffShareRecord] {
	t.Helper()
	b, err := json.Marshal(recs)
	if err != nil {
		t.Fatal(err)
	}
	var out cutoffheld.Records[CutoffShareRecord]
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
