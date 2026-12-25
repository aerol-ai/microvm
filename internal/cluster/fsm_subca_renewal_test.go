package cluster

import (
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// subCALog applies opSubCARenewal entries to one FSM and keeps them, so a
// test can replay the same log on another.
type subCALog struct {
	t       *testing.T
	f       *placementFSM
	entries [][]byte
}

func newSubCALog(t *testing.T) *subCALog {
	return &subCALog{t: t, f: newPlacementFSM()}
}

func (l *subCALog) apply(step SubCARenewalStep, stamp int64) (subCARenewalApplyResult, error) {
	l.t.Helper()
	data, err := encodeCommand(command{Op: opSubCARenewal, StampUnixNano: stamp, SubCARenewal: &step})
	if err != nil {
		l.t.Fatal(err)
	}
	l.entries = append(l.entries, data)
	return applySubCAEntry(l.f, data)
}

func applySubCAEntry(f *placementFSM, data []byte) (subCARenewalApplyResult, error) {
	f.mu.RLock()
	idx := f.version + 1
	f.mu.RUnlock()
	out := f.Apply(&raft.Log{Index: idx, Data: data})
	if err := asApplyErr(out); err != nil {
		return subCARenewalApplyResult{}, err
	}
	res, _ := out.(subCARenewalApplyResult)
	return res, nil
}

func reqStep(id string) SubCARenewalStep {
	return SubCARenewalStep{Step: subCAStepRequest, ID: id, CSR: "csr-" + id, Current: "current"}
}

func signStep(id, cert string) SubCARenewalStep {
	return SubCARenewalStep{Step: subCAStepSign, ID: id, Certificate: cert}
}

func installedStep(id string) SubCARenewalStep {
	return SubCARenewalStep{Step: subCAStepInstalled, ID: id}
}

// Every step, in order, and each one again. A step already applied
// changes nothing and answers the record as it is (the stamps too), so a
// retried proposal or a replayed log never moves a renewal; a step the
// record cannot take is refused the same way on every replica.
func TestFSMSubCARenewalSteps(t *testing.T) {
	l := newSubCALog(t)
	for _, tc := range []struct {
		name    string
		step    SubCARenewalStep
		changed bool
		id      string
		state   string
		err     string
	}{
		{name: "request a", step: reqStep("a"), changed: true, id: "a", state: subcawire.StatePending},
		{name: "request a again", step: reqStep("a"), id: "a", state: subcawire.StatePending},
		{name: "request b while a is pending answers a", step: reqStep("b"), id: "a", state: subcawire.StatePending},
		{name: "sign b, not open", step: signStep("b", "x"), err: "no renewal b is open"},
		{name: "installed a before it is signed", step: installedStep("a"), err: "no signed renewal a"},
		{name: "sign a", step: signStep("a", "x"), changed: true, id: "a", state: subcawire.StateSigned},
		{name: "sign a again, the same certificate", step: signStep("a", "x"), id: "a", state: subcawire.StateSigned},
		{name: "sign a with another certificate", step: signStep("a", "y"), err: "already signed with another certificate"},
		{name: "request b while a is signed answers a", step: reqStep("b"), id: "a", state: subcawire.StateSigned},
		{name: "request a again while signed", step: reqStep("a"), id: "a", state: subcawire.StateSigned},
		{name: "installed a", step: installedStep("a"), changed: true, id: "a", state: subcawire.StateInstalled},
		{name: "installed a again", step: installedStep("a"), id: "a", state: subcawire.StateInstalled},
		{name: "sign a again after installed", step: signStep("a", "x"), id: "a", state: subcawire.StateInstalled},
		{name: "request a again after installed", step: reqStep("a"), id: "a", state: subcawire.StateInstalled},
		{name: "request b after a is installed", step: reqStep("b"), changed: true, id: "b", state: subcawire.StatePending},
		{name: "sign a, no longer open", step: signStep("a", "x"), err: "no renewal a is open"},
		{name: "installed a, no longer open", step: installedStep("a"), err: "no signed renewal a"},
		{name: "no ID", step: SubCARenewalStep{Step: subCAStepRequest, CSR: "c", Current: "c"}, err: "needs a renewal ID"},
		{name: "a request with no CSR", step: SubCARenewalStep{Step: subCAStepRequest, ID: "c", Current: "c"}, err: "needs the CSR"},
		{name: "a request with no current certificate", step: SubCARenewalStep{Step: subCAStepRequest, ID: "c", CSR: "c"}, err: "needs the CSR"},
		{name: "sign with no certificate", step: SubCARenewalStep{Step: subCAStepSign, ID: "b"}, err: "sign needs the certificate"},
		{name: "an unknown step", step: SubCARenewalStep{Step: "revoke", ID: "b"}, err: `unknown step "revoke"`},
	} {
		before := l.f.subCARenewalView()
		res, err := l.apply(tc.step, int64(len(l.entries)+1)*10)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("%s: err = %v, want %q", tc.name, err, tc.err)
			}
			if got := l.f.subCARenewalView(); !reflect.DeepEqual(got, before) {
				t.Fatalf("%s: a refused step changed the record: %+v, was %+v", tc.name, got, before)
			}
			continue
		}
		if err != nil || res.Changed != tc.changed || res.Record.ID != tc.id || res.Record.State() != tc.state {
			t.Fatalf("%s: = %+v %v", tc.name, res, err)
		}
		if got := l.f.subCARenewalView(); got == nil || *got != res.Record {
			t.Fatalf("%s: the record is %+v, the answer %+v", tc.name, got, res.Record)
		}
		if !tc.changed && !reflect.DeepEqual(l.f.subCARenewalView(), before) {
			t.Fatalf("%s: a repeat changed the record: %+v, was %+v", tc.name, l.f.subCARenewalView(), before)
		}
	}
	// The stamps are the entries', never the clock: a, then b, each from
	// the entry that moved it.
	got := l.f.subCARenewalView()
	if got.RequestedAt != 150 || got.SignedAt != 0 || got.InstalledAt != 0 || got.CSR != "csr-b" || got.Current != "current" {
		t.Fatalf("b = %+v", got)
	}

	// The same log on a fresh FSM ends in the same record, and so does
	// each entry applied twice in a row: a replay, or a proposal that went
	// in twice.
	for _, twice := range []bool{false, true} {
		f := newPlacementFSM()
		for _, e := range l.entries {
			_, _ = applySubCAEntry(f, e)
			if twice {
				_, _ = applySubCAEntry(f, e)
			}
		}
		if again := f.subCARenewalView(); !reflect.DeepEqual(again, got) {
			t.Fatalf("replay (twice %v) = %+v, want %+v", twice, again, got)
		}
	}
}

func replaceStep(id, replaces string) SubCARenewalStep {
	s := reqStep(id)
	s.Replaces = replaces
	return s
}

// A request replaces the open renewal only when it names it by its ID,
// pending or signed. Named again (a replay, or a proposal that crossed
// another step), it changes nothing: the record it names is gone. An entry
// with no Replaces, as an older leader wrote, keeps the open record.
func TestFSMSubCARenewalReplace(t *testing.T) {
	l := newSubCALog(t)
	replaceB := -1
	for _, tc := range []struct {
		name    string
		step    SubCARenewalStep
		changed bool
		id      string
		state   string
		err     string
	}{
		{name: "request a", step: reqStep("a"), changed: true, id: "a", state: subcawire.StatePending},
		{name: "b naming another renewal answers a", step: replaceStep("b", "x"), id: "a", state: subcawire.StatePending},
		{name: "b naming none answers a", step: reqStep("b"), id: "a", state: subcawire.StatePending},
		{name: "b replaces pending a", step: replaceStep("b", "a"), changed: true, id: "b", state: subcawire.StatePending},
		{name: "b replaces a again", step: replaceStep("b", "a"), id: "b", state: subcawire.StatePending},
		{name: "c naming a, gone, answers b", step: replaceStep("c", "a"), id: "b", state: subcawire.StatePending},
		{name: "b naming itself answers b", step: replaceStep("b", "b"), id: "b", state: subcawire.StatePending},
		{name: "sign a, replaced", step: signStep("a", "x"), err: "no renewal a is open"},
		{name: "sign b", step: signStep("b", "y"), changed: true, id: "b", state: subcawire.StateSigned},
		{name: "c replaces signed b", step: replaceStep("c", "b"), changed: true, id: "c", state: subcawire.StatePending},
		{name: "c replaces b again", step: replaceStep("c", "b"), id: "c", state: subcawire.StatePending},
		{name: "installed b, replaced", step: installedStep("b"), err: "no signed renewal b"},
		{name: "sign c", step: signStep("c", "z"), changed: true, id: "c", state: subcawire.StateSigned},
		{name: "installed c", step: installedStep("c"), changed: true, id: "c", state: subcawire.StateInstalled},
		{name: "c replaces b after c is installed", step: replaceStep("c", "b"), id: "c", state: subcawire.StateInstalled},
		// An installed renewal is not open: the next request opens a new
		// one whatever it names.
		{name: "d naming installed c opens d", step: replaceStep("d", "c"), changed: true, id: "d", state: subcawire.StatePending},
	} {
		if tc.name == "b replaces pending a" {
			replaceB = len(l.entries)
		}
		before := l.f.subCARenewalView()
		res, err := l.apply(tc.step, int64(len(l.entries)+1)*10)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("%s: err = %v, want %q", tc.name, err, tc.err)
			}
			continue
		}
		if err != nil || res.Changed != tc.changed || res.Record.ID != tc.id || res.Record.State() != tc.state {
			t.Fatalf("%s: = %+v %v", tc.name, res, err)
		}
		if !tc.changed && !reflect.DeepEqual(l.f.subCARenewalView(), before) {
			t.Fatalf("%s: a repeat changed the record: %+v, was %+v", tc.name, l.f.subCARenewalView(), before)
		}
	}
	// The replacement is a new record: its own CSR and stamp, nothing of
	// the one it replaced.
	want := l.f.subCARenewalView()
	if want.CSR != "csr-d" || want.RequestedAt != 160 || want.Certificate != "" || want.SignedAt != 0 {
		t.Fatalf("d = %+v", want)
	}

	// Replayed on a fresh FSM, once or each entry twice: the same record.
	for _, twice := range []bool{false, true} {
		f := newPlacementFSM()
		for _, e := range l.entries {
			_, _ = applySubCAEntry(f, e)
			if twice {
				_, _ = applySubCAEntry(f, e)
			}
		}
		if got := f.subCARenewalView(); !reflect.DeepEqual(got, want) {
			t.Fatalf("replay (twice %v) = %+v, want %+v", twice, got, want)
		}
	}

	// Restored from a snapshot taken right after b replaced a, then the
	// replace entry again and the rest of the log: the same record, and
	// the replace again changes nothing.
	f := newPlacementFSM()
	for _, e := range l.entries[:replaceB+1] {
		_, _ = applySubCAEntry(f, e)
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSM(t, f))); err != nil {
		t.Fatal(err)
	}
	b := restored.subCARenewalView()
	if b == nil || b.ID != "b" {
		t.Fatalf("restored = %+v", b)
	}
	if res, err := applySubCAEntry(restored, l.entries[replaceB]); err != nil || res.Changed || !reflect.DeepEqual(restored.subCARenewalView(), b) {
		t.Fatalf("the replace on the restored record = %+v %v", res, err)
	}
	for _, e := range l.entries[replaceB+1:] {
		_, _ = applySubCAEntry(restored, e)
	}
	if got := restored.subCARenewalView(); !reflect.DeepEqual(got, want) {
		t.Fatalf("restored and replayed = %+v, want %+v", got, want)
	}
}

func TestFSMSubCARenewalRefusesNoPayload(t *testing.T) {
	f := newPlacementFSM()
	data, err := encodeCommand(command{Op: opSubCARenewal, StampUnixNano: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := applySubCAEntry(f, data); err == nil || !strings.Contains(err.Error(), "needs a renewal ID") {
		t.Fatalf("no payload = %v", err)
	}
	if f.subCARenewalView() != nil {
		t.Fatal("a refused entry made a record")
	}
}

// The record is in the snapshot. A snapshot from before it restores none
// and clears one the restoring FSM had.
func TestFSMSubCARenewalSnapshot(t *testing.T) {
	l := newSubCALog(t)
	for _, s := range []SubCARenewalStep{reqStep("a"), signStep("a", "x")} {
		if _, err := l.apply(s, 7); err != nil {
			t.Fatal(err)
		}
	}
	want := l.f.subCARenewalView()
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSM(t, l.f))); err != nil {
		t.Fatal(err)
	}
	if got := restored.subCARenewalView(); !reflect.DeepEqual(got, want) {
		t.Fatalf("restored = %+v, want %+v", got, want)
	}
	// The view is a copy: changing it changes nothing in the FSM.
	got := restored.subCARenewalView()
	got.Certificate = "changed"
	if restored.subCARenewalView().Certificate != "x" {
		t.Fatal("the view shares the record")
	}
	if err := restored.Restore(io.NopCloser(persistFSM(t, newPlacementFSM()))); err != nil {
		t.Fatal(err)
	}
	if got := restored.subCARenewalView(); got != nil {
		t.Fatalf("an old snapshot restored %+v", got)
	}
}
